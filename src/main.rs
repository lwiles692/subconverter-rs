#![forbid(unsafe_code)]
//! Binary entry point for the Safe Rust `subconverter` backend.
//!
//! Replaces C++ fixed-buffer `realpath`/`strcpy` `setcd()`, `system()` title
//! injection, and async-signal-unsafe signal handlers with 100% Safe Rust.

use std::path::Path;
use std::sync::Arc;
use tokio::sync::RwLock;

use subconverter_rs::config::{read_conf, Settings};
use subconverter_rs::server::generator_cli::simple_generator;
use subconverter_rs::server::webget::refresh_rulesets;
use subconverter_rs::server::{run_server, AppState};
use subconverter_rs::utils::file::{file_copy, file_exist};
use subconverter_rs::utils::TriBool;

#[derive(Debug, Default)]
struct CliArgs {
    pref_path: Option<String>,
    generator_mode: bool,
    generate_profiles: Option<String>,
    cfw_child_process: bool,
    log_path: Option<String>,
}

fn parse_cli_args(args: &[String]) -> CliArgs {
    let mut parsed = CliArgs::default();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-cfw" => parsed.cfw_child_process = true,
            "-g" | "--gen" => parsed.generator_mode = true,
            "-f" | "--file" if i + 1 < args.len() => {
                i += 1;
                parsed.pref_path = Some(args[i].clone());
            }
            "--artifact" if i + 1 < args.len() => {
                i += 1;
                parsed.generate_profiles = Some(args[i].clone());
            }
            "-l" | "--log" if i + 1 < args.len() => {
                i += 1;
                parsed.log_path = Some(args[i].clone());
            }
            _ => {}
        }
        i += 1;
    }
    parsed
}

/// Safely changes working directory to the parent directory of `file` and
/// rewrites `file` to its basename (fixing C++ `realpath` 1024-byte overflow).
fn setcd(file: &mut String) {
    let Ok(canon) = std::fs::canonicalize(&*file) else {
        return;
    };
    let Some(parent) = canon.parent() else {
        return;
    };
    let Some(name) = canon.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    if std::env::set_current_dir(parent).is_ok() {
        *file = name.to_string();
    }
}

fn discover_pref_path() -> String {
    if file_exist("pref.toml", false) {
        return "pref.toml".to_string();
    }
    if file_exist("pref.yml", false) {
        return "pref.yml".to_string();
    }
    if file_exist("pref.ini", false) {
        return "pref.ini".to_string();
    }
    if file_exist("pref.example.toml", false) {
        let _ = file_copy("pref.example.toml", "pref.toml");
        return "pref.toml".to_string();
    }
    if file_exist("pref.example.yml", false) {
        let _ = file_copy("pref.example.yml", "pref.yml");
        return "pref.yml".to_string();
    }
    if file_exist("pref.example.ini", false) {
        let _ = file_copy("pref.example.ini", "pref.ini");
    }
    "pref.ini".to_string()
}

fn apply_env_overrides(settings: &mut Settings) {
    if let Ok(val) = std::env::var("API_MODE") {
        settings.api_mode = TriBool::parse_icase(&val).get(settings.api_mode);
    }
    if let Ok(val) = std::env::var("MANAGED_PREFIX") {
        if !val.is_empty() {
            settings.managed_config_prefix = val;
        }
    }
    if let Ok(val) = std::env::var("API_TOKEN") {
        if !val.is_empty() {
            settings.access_token = val;
        }
    }
    if let Ok(val) = std::env::var("PORT") {
        if !val.trim().is_empty() {
            if let Ok(port) = val.trim().parse::<u16>() {
                settings.listen_port = port;
            }
        }
    }
}

fn init_tracing(log_path: Option<&str>) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if let Some(path) = log_path {
        if let Ok(file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(Arc::new(file))
                .with_ansi(false)
                .try_init();
            return;
        }
    }
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let cli = parse_cli_args(&raw_args);
    init_tracing(cli.log_path.as_deref());

    let mut pref_path = if let Some(explicit) = cli.pref_path {
        explicit
    } else {
        if let Some(exe) = raw_args.first() {
            let mut exe_str = exe.clone();
            if Path::new(&exe_str).exists() {
                setcd(&mut exe_str);
            }
        }
        discover_pref_path()
    };
    setcd(&mut pref_path);

    tracing::info!("SubConverter {} starting up..", subconverter_rs::VERSION);
    let mut settings = match read_conf(&pref_path) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!("Failed to load '{pref_path}': {err}; using defaults");
            Settings {
                pref_path: pref_path.clone(),
                ..Settings::default()
            }
        }
    };
    settings.pref_path = pref_path;
    if cli.cfw_child_process {
        settings.cfw_child_process = true;
        settings.update_ruleset_on_request = true;
    }
    if cli.generator_mode {
        settings.generator_mode = true;
    }
    if let Some(profiles) = cli.generate_profiles {
        settings.generate_profiles = profiles;
    }
    apply_env_overrides(&mut settings);

    let cache = subconverter_rs::server::webget::FetchCache::default();
    if !settings.update_ruleset_on_request {
        settings.rulesets_content = refresh_rulesets(&settings, &cache).await;
    }

    let state = Arc::new(RwLock::new(AppState {
        settings: Arc::new(settings),
        cache,
    }));
    let gen_mode = state.read().await.settings.generator_mode;
    if gen_mode {
        match simple_generator(state).await {
            Ok(code) => std::process::exit(code),
            Err(err) => {
                tracing::error!("Generator failed: {err}");
                std::process::exit(-1);
            }
        }
    }

    if let Err(err) = run_server(state).await {
        tracing::error!("HTTP server exited with error: {err}");
        std::process::exit(1);
    }
}
