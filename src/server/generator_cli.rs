//! Headless CLI artifact generator (`-g` / `--gen` / `--artifact`).
//!
//! Mirrors C++ `simpleGenerator()` while fixing the bug that wrote a bare UTF-8
//! BOM file when a `direct=true` fetch failed or returned an empty payload.

use axum::http::{HeaderMap, StatusCode};

use crate::error::SubResult;
use crate::parser::info::sub_info_to_message;
use crate::server::endpoints_sub::converters::getprofile_internal;
use crate::server::endpoints_sub::{subconverter_inner, SubOutput};
use crate::server::webget::{fetch_with_headers, parse_proxy, FetchOptions};
use crate::server::SharedState;
use crate::utils::file::{file_get, file_write};
use crate::utils::ini_reader::IniReader;

/// Generates configured artifacts from `generate.ini` in headless CLI mode.
///
/// Returns `Ok(0)` when all selected artifacts succeed, or a negative exit code
/// matching C++ `simpleGenerator()` conventions on missing/invalid configs.
pub async fn simple_generator(state: SharedState) -> SubResult<i32> {
    tracing::info!("Reading generator configuration...");
    let config = file_get("generate.ini", false);
    if config.is_empty() {
        tracing::error!("Generator configuration not found or empty!");
        return Ok(-1);
    }
    let mut ini = IniReader::new();
    if let Err(err) = ini.parse(&config) {
        tracing::error!("Generator configuration broken! Reason: {err}");
        return Ok(-2);
    }

    let (settings, cache) = {
        let guard = state.read().await;
        (guard.settings.clone(), guard.cache.clone())
    };
    let all_sections = ini.get_section_names();
    let sections = match select_sections(&all_sections, &settings.generate_profiles) {
        Ok(list) => list,
        Err(missing) => {
            tracing::error!("Artifact '{missing}' not found in generator settings!");
            return Ok(-3);
        }
    };

    let proxy = parse_proxy(&settings.proxy_subscription);
    let single = sections.len() == 1;
    let empty_hdrs = HeaderMap::new();

    for sec in sections {
        tracing::info!("Generating artifact '{sec}'...");
        if !ini.item_exist(&sec, "path") {
            tracing::error!("Artifact '{sec}' output path missing! Skipping...");
            continue;
        }
        let path = ini.get(&sec, "path");
        let output = if ini.item_exist(&sec, "profile") {
            let profile = ini.get(&sec, "profile");
            let args = vec![
                ("name".to_string(), profile),
                ("token".to_string(), settings.access_token.clone()),
                ("expand".to_string(), "true".to_string()),
            ];
            getprofile_internal(state.clone(), &args, &empty_hdrs).await
        } else if ini.get_bool(&sec, "direct", false) {
            let url = ini.get(&sec, "url");
            let opts = FetchOptions {
                proxy: &proxy,
                cache_ttl: settings.cache_subscription,
                scope_limit: true,
                max_size: settings.max_allowed_download_size,
                serve_cache_on_fail: settings.serve_cache_on_fetch_fail,
                request_headers: None,
                cache: Some(&cache),
            };
            let content = fetch_with_headers(&url, &opts).await.0;
            if content.is_empty() {
                tracing::error!("Artifact '{sec}' generate ERROR! Empty or failed direct fetch.");
                if single {
                    return Ok(-1);
                }
                continue;
            }
            // Only prepend UTF-8 BOM when content is non-empty.
            if let Err(err) = file_write(&path, &format!("\u{feff}{content}"), true) {
                tracing::error!("Failed writing artifact '{path}': {err}");
                if single {
                    return Ok(-1);
                }
            }
            continue;
        } else {
            let mut args: Vec<(String, String)> = ini
                .get_items(&sec)
                .into_iter()
                .filter(|(k, _)| k != "path")
                .collect();
            args.push(("expand".to_string(), "true".to_string()));
            subconverter_inner(state.clone(), &args, &empty_hdrs, false).await
        };

        if handle_output(&sec, &path, &output, single) == -1 {
            return Ok(-1);
        }
    }
    tracing::info!("All artifacts generated. Exiting...");
    Ok(0)
}

fn select_sections(all: &[String], filter: &str) -> Result<Vec<String>, String> {
    if filter.is_empty() {
        return Ok(all.to_vec());
    }
    let mut selected = Vec::new();
    for raw in filter.split(',') {
        let name = raw.trim();
        if all.iter().any(|s| s == name) {
            selected.push(name.to_string());
        } else {
            return Err(name.to_string());
        }
    }
    Ok(selected)
}

fn handle_output(section: &str, path: &str, output: &SubOutput, single: bool) -> i32 {
    if output.status != StatusCode::OK {
        tracing::error!("Artifact '{section}' generate ERROR! Reason: {}", output.body);
        return if single { -1 } else { 0 };
    }
    if let Err(err) = file_write(path, &output.body, true) {
        tracing::error!("Failed writing artifact '{path}': {err}");
        return if single { -1 } else { 0 };
    }
    if let Some(info) = output.headers.get("Subscription-UserInfo") {
        tracing::info!("User Info for artifact '{section}': {}", sub_info_to_message(info));
    }
    tracing::info!("Artifact '{section}' generate SUCCESS!");
    0
}
