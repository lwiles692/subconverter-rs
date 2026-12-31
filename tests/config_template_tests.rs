//! Integration tests for config loaders (INI/YAML/TOML), `!!script:` & `scope_limit`,
//! `minijinja` template rendering (`all_base.tpl` for all 9 targets + security guards),
//! and `IniReader` regressions.

use std::fs;
use std::path::PathBuf;

use subconverter_rs::config::{load_external_config, read_conf, read_conf_str, Settings};
use subconverter_rs::generator::templates::render_template;
use subconverter_rs::generator::TemplateArgs;
use subconverter_rs::model::RegexMatchConfig;
use subconverter_rs::utils::ini_reader::IniReader;

fn repo_base_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("base")
}

#[test]
fn load_pref_examples_ini_yaml_toml() {
    let base = repo_base_dir();
    let ini = read_conf(base.join("pref.example.ini").to_str().unwrap()).expect("pref.example.ini");
    let yml = read_conf(base.join("pref.example.yml").to_str().unwrap()).expect("pref.example.yml");
    let toml =
        read_conf(base.join("pref.example.toml").to_str().unwrap()).expect("pref.example.toml");

    assert!(ini.listen_port > 0);
    assert!(yml.listen_port > 0);
    assert!(toml.listen_port > 0);
    assert!(!ini.base_path.is_empty());
    assert!(!yml.base_path.is_empty());
    assert!(!toml.base_path.is_empty());

    // TOML with YAML-like comment must still parse as TOML.
    let tricky = "# common: misleading\nversion = 1\n[common]\napi_mode = false\n[server]\nport = 25599\n";
    let parsed = read_conf_str(tricky, "pref.conf").expect("TOML fallback");
    assert!(!parsed.api_mode);
    assert_eq!(parsed.listen_port, 25599);
}

#[test]
fn load_external_configs_script_prefix_template_args_and_scope_limit() {
    let base = repo_base_dir();
    let settings = Settings::default();
    let mut tpl = TemplateArgs::default();
    tpl.request_params.insert("flag".into(), "true".into());
    tpl.global_vars.insert("clash.http_port".into(), "7890".into());

    for ext in ["ini", "yml", "toml"] {
        let path = base.join("config").join(format!("example_external_config.{ext}"));
        let raw = fs::read_to_string(&path).expect("external config readable");
        let cfg = load_external_config(&raw, &settings, &tpl)
            .unwrap_or_else(|e| panic!("failed {ext}: {e}"));
        assert_eq!(cfg.clash_rule_base, "base/forcerule.yml");
    }

    // Unquoted template_args expression in external config renders properly.
    let tpl_ext = "[custom]\nclash_rule_base={{ request.flag }}\n";
    let loaded = load_external_config(tpl_ext, &settings, &tpl).unwrap();
    assert_eq!(loaded.clash_rule_base, "true");

    // Both `!!script:` and `script:` prefixes parsed cleanly.
    let r1 = RegexMatchConfig::from_ini("!!script:function rename(n){return n}", '@');
    assert_eq!(r1.script, "function rename(n){return n}");
    let r2 = RegexMatchConfig::from_ini("script:return 'x'", '@');
    assert_eq!(r2.script, "return 'x'");

    // External TOML honors api_mode scope_limit for !!import: (outside-base path rejected).
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("outside.txt");
    fs::write(&secret, "SECRET_RULE").unwrap();
    let scoped = Settings {
        api_mode: true,
        ..Settings::default()
    };
    let toml_ext = format!(
        "[custom]\n[[rulesets]]\ngroup = \"DIRECT\"\nruleset = \"!!import:{}\"\n",
        secret.display()
    );
    let ext_cfg = load_external_config(&toml_ext, &scoped, &TemplateArgs::default()).unwrap();
    assert!(
        ext_cfg.surge_ruleset.iter().all(|r| !r.url.contains("SECRET_RULE")),
        "scope_limit must block outside-base !!import"
    );
}

#[test]
fn render_all_base_tpl_for_all_9_targets() {
    let tpl = fs::read_to_string(repo_base_dir().join("base").join("all_base.tpl"))
        .expect("all_base.tpl readable");
    let targets = [
        "clash",
        "surge",
        "loon",
        "quan",
        "quanx",
        "mellow",
        "surfboard",
        "sssub",
        "singbox",
    ];
    for target in targets {
        let mut args = TemplateArgs::default();
        args.request_params.insert("target".into(), target.into());
        args.request_params.insert("ver".into(), "4".into());
        let rendered =
            render_template(&tpl, &args, "").unwrap_or_else(|e| panic!("{target}: {e}"));
        assert!(!rendered.trim().is_empty(), "empty render for {target}");
    }
}

#[test]
fn template_callbacks_traversal_and_cycle_rejection() {
    let mut args = TemplateArgs {
        managed_config_prefix: "https://sub.example".into(),
        ..TemplateArgs::default()
    };
    args.global_vars.insert("a.flag".into(), "true".into());
    args.request_params.insert("k".into(), "v".into());

    let src = concat!(
        "{% set x = 'hi' %}{{ x }}|",
        "{{ UrlEncode('a b') }}|",
        "{{ UrlDecode('a+b') }}|",
        "{{ trim(' z ') }}|",
        "{{ trim_of('/p/', '/') }}|",
        "{{ find('HK-01', 'HK') }}|",
        "{{ replace('ab', 'a', 'c') }}|",
        "{{ startsWith('abc', 'a') }}|",
        "{{ endsWith('abc', 'c') }}|",
        "{{ bool(global.a.flag) }}|",
        "{{ string(42) }}|",
        "{{ or(false, true) }}|",
        "{{ and(true, true) }}|",
        "{{ default(global.missing, 'def') }}|",
        "{{ getLink('/sub') }}|",
        "{{ fetch('http://127.0.0.1:9') }}|",
        "{{ request._args }}"
    );
    let out = render_template(src, &args, "").unwrap();
    assert_eq!(
        out,
        "hi|a%20b|a b|z|p|True|cb|True|True|True|42|True|True|def|https://sub.example/sub||k=v"
    );

    // Empty scope rejects include; sibling prefix escape & self-cycle rejected.
    assert!(render_template("{% include 'a.tpl' %}", &args, "").is_err());

    let dir = tempfile::tempdir().unwrap();
    let scope = dir.path().join("tpl");
    let sibling = dir.path().join("tpl_evil");
    fs::create_dir_all(&scope).unwrap();
    fs::create_dir_all(&sibling).unwrap();
    fs::write(scope.join("ok.tpl"), "INSIDE").unwrap();
    fs::write(scope.join("cyc.tpl"), "{% include 'cyc.tpl' %}").unwrap();
    fs::write(sibling.join("secret.tpl"), "LEAK").unwrap();

    let scope_str = scope.to_str().unwrap();
    assert_eq!(render_template("{% include 'ok.tpl' %}", &args, scope_str).unwrap(), "INSIDE");
    let rel_escape = "{% include '../tpl_evil/secret.tpl' %}";
    assert!(render_template(rel_escape, &args, scope_str).is_err());
    let abs_escape = format!("{{% include '{}' %}}", sibling.join("secret.tpl").display());
    assert!(render_template(&abs_escape, &args, scope_str).is_err());
    assert!(render_template("{% include 'cyc.tpl' %}", &args, scope_str).is_err());
}

#[test]
fn ini_reader_dup_section_merge_escape_and_direct_save() {
    let mut ini = IniReader::new();
    ini.allow_dup_section_titles = true;
    ini.add_direct_save_section("Raw");

    let text = concat!(
        "[Sec]\n",
        "a=1\n",
        "escaped=foo\\=bar\n",
        "tabbed=x\\ty\n",
        "[Raw]\n",
        "# keep comment\n",
        "rawline=x=y\n",
        "[Sec]\n",
        "b=2\n"
    );
    ini.parse(text).expect("valid INI with dup section");
    assert_eq!(ini.get("Sec", "a"), "1");
    assert_eq!(ini.get("Sec", "b"), "2");
    assert_eq!(ini.get("Sec", "escaped"), "foo\\=bar");
    assert_eq!(ini.get("Sec", "tabbed"), "x\ty");

    let raw_items = ini.get_all("Raw", "{NONAME}");
    assert!(raw_items.iter().any(|l| l.contains("# keep comment")));
    assert!(raw_items.iter().any(|l| l == "rawline=x=y"));

    let dumped = ini.to_ini_string();
    assert!(dumped.contains("# keep comment"));
    assert!(dumped.contains("a=1"));
    assert!(dumped.contains("b=2"));
}
