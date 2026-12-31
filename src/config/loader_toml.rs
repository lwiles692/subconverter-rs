//! TOML configuration loader mirroring `readTOMLConf()` and `loadExternalTOML()`.
//!
//! Fixes C++ bugs:
//! - Missing `serve_cache_on_fetch_fail` parsing in `[advanced]`.
//! - Missing `importItems` expansion on `[userinfo]` `stream_rule`/`time_rule`.
//! - `template_path` default typo (`"template"` -> `"templates"`).
//! - Missing `disable_udp` alias alongside `disable-udp` in proxy groups.
//! - `template_args` formatted with literal TOML quotes via `toml::format()`.
//! - Hardcoded `scope_limit = false` traversal bypass in external TOML configs.

mod items;

use toml::{Table, Value};

use crate::config::import::normalize_log_level;
use crate::config::{ExternalConfig, Settings};
use crate::error::{SubError, SubResult};

use items::{
    get_str_vec, parse_group, parse_regmatch, parse_ruleset, read_imported_array, read_kv_entries,
    set_bool, set_num, set_str, set_tribool, val_to_str,
};

fn apply_common_and_pref(root: &Table, s: &mut Settings) {
    if let Some(sec) = root.get("common").and_then(Value::as_table) {
        if let Some(urls) = get_str_vec(sec, "default_url") {
            s.default_urls = urls.join("|");
        }
        if let Some(urls) = get_str_vec(sec, "insert_url") {
            s.insert_urls = urls.join("|");
        }
        set_bool(sec, "api_mode", &mut s.api_mode);
        set_str(sec, "api_access_token", &mut s.access_token);
        if let Some(v) = get_str_vec(sec, "exclude_remarks") {
            s.exclude_remarks = v;
        }
        if let Some(v) = get_str_vec(sec, "include_remarks") {
            s.include_remarks = v;
        }
        set_tribool(sec, "enable_insert", &mut s.enable_insert);
        set_bool(sec, "prepend_insert_url", &mut s.prepend_insert);
        let enable_filter = sec
            .get("enable_filter")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        s.filter_script = if enable_filter {
            sec.get("filter_script")
                .and_then(val_to_str)
                .unwrap_or_default()
        } else {
            String::new()
        };
        set_str(sec, "default_external_config", &mut s.default_ext_config);
        set_str(sec, "base_path", &mut s.base_path);
        set_str(sec, "clash_rule_base", &mut s.clash_base);
        set_str(sec, "surge_rule_base", &mut s.surge_base);
        set_str(sec, "surfboard_rule_base", &mut s.surfboard_base);
        set_str(sec, "mellow_rule_base", &mut s.mellow_base);
        set_str(sec, "quan_rule_base", &mut s.quan_base);
        set_str(sec, "quanx_rule_base", &mut s.quanx_base);
        set_str(sec, "loon_rule_base", &mut s.loon_base);
        set_str(sec, "sssub_rule_base", &mut s.sssub_base);
        set_str(sec, "singbox_rule_base", &mut s.singbox_base);
        set_str(sec, "proxy_config", &mut s.proxy_config);
        set_str(sec, "proxy_ruleset", &mut s.proxy_ruleset);
        set_str(sec, "proxy_subscription", &mut s.proxy_subscription);
        set_bool(sec, "append_proxy_type", &mut s.append_type);
        set_bool(sec, "reload_conf_on_request", &mut s.reload_conf_on_request);
    }
    if let Some(ui) = root.get("userinfo").and_then(Value::as_table) {
        s.stream_node_rules = read_imported_array(ui, "stream_rule", false)
            .iter()
            .filter_map(parse_regmatch)
            .collect();
        s.time_node_rules = read_imported_array(ui, "time_rule", false)
            .iter()
            .filter_map(parse_regmatch)
            .collect();
    }
    if let Some(np) = root.get("node_pref").and_then(Value::as_table) {
        set_tribool(np, "udp_flag", &mut s.udp_flag);
        set_tribool(np, "tcp_fast_open_flag", &mut s.tfo_flag);
        set_tribool(np, "skip_cert_verify_flag", &mut s.skip_cert_verify);
        set_tribool(np, "tls13_flag", &mut s.tls13_flag);
        set_bool(np, "sort_flag", &mut s.enable_sort);
        set_str(np, "sort_script", &mut s.sort_script);
        set_bool(np, "filter_deprecated_nodes", &mut s.filter_deprecated);
        set_bool(np, "append_sub_userinfo", &mut s.append_userinfo);
        set_bool(np, "clash_use_new_field_name", &mut s.clash_use_new_field);
        set_str(np, "clash_proxies_style", &mut s.clash_proxies_style);
        set_str(np, "clash_proxy_groups_style", &mut s.clash_proxy_groups_style);
        set_bool(np, "singbox_add_clash_modes", &mut s.singbox_add_clash_modes);
        s.renames = read_imported_array(np, "rename_node", false)
            .iter()
            .filter_map(parse_regmatch)
            .collect();
    }
}

fn apply_remaining_sections(root: &Table, s: &mut Settings) {
    if let Some(m) = root.get("managed_config").and_then(Value::as_table) {
        set_bool(m, "write_managed_config", &mut s.write_managed_config);
        set_str(m, "managed_config_prefix", &mut s.managed_config_prefix);
        set_num(m, "config_update_interval", &mut s.update_interval);
        set_bool(m, "config_update_strict", &mut s.update_strict);
        set_str(m, "quanx_device_id", &mut s.quanx_dev_id);
    }
    if let Some(se) = root.get("surge_external_proxy").and_then(Value::as_table) {
        set_str(se, "surge_ssr_path", &mut s.surge_ssr_path);
        set_bool(se, "resolve_hostname", &mut s.surge_resolve_hostname);
    }
    if let Some(em) = root.get("emojis").and_then(Value::as_table) {
        set_bool(em, "add_emoji", &mut s.add_emoji);
        set_bool(em, "remove_old_emoji", &mut s.remove_emoji);
        s.emojis = read_imported_array(em, "emoji", false)
            .iter()
            .filter_map(parse_regmatch)
            .collect();
    }
    s.custom_proxy_groups = read_imported_array(root, "custom_groups", false)
        .iter()
        .filter_map(parse_group)
        .collect();
    if let Some(rs) = root.get("ruleset").and_then(Value::as_table) {
        set_bool(rs, "enabled", &mut s.enable_rule_gen);
        if s.enable_rule_gen {
            set_bool(rs, "overwrite_original_rules", &mut s.overwrite_original_rules);
            set_bool(rs, "update_ruleset_on_request", &mut s.update_ruleset_on_request);
        } else {
            s.overwrite_original_rules = false;
            s.update_ruleset_on_request = false;
        }
    }
    s.custom_rulesets = read_imported_array(root, "rulesets", false)
        .iter()
        .filter_map(parse_ruleset)
        .collect();
    if let Some(tpl) = root.get("template").and_then(Value::as_table) {
        if let Some(p) = tpl.get("template_path").and_then(Value::as_str) {
            if !p.trim().is_empty() {
                s.template_path = p.to_string();
            }
        }
        let globals = read_kv_entries(tpl.get("globals").and_then(Value::as_array), "key", "value");
        s.template_vars = globals.into_iter().collect();
    }
    let aliases = read_kv_entries(root.get("aliases").and_then(Value::as_array), "uri", "target");
    s.aliases = aliases.into_iter().collect();
    if let Some(srv) = root.get("server").and_then(Value::as_table) {
        set_str(srv, "listen", &mut s.listen_address);
        set_num(srv, "port", &mut s.listen_port);
        set_str(srv, "serve_file_root", &mut s.serve_file_root);
    }
    if let Some(adv) = root.get("advanced").and_then(Value::as_table) {
        set_bool(adv, "print_debug_info", &mut s.print_dbg_info);
        let raw_lvl = adv
            .get("log_level")
            .and_then(Value::as_str)
            .unwrap_or_default();
        s.log_level = normalize_log_level(raw_lvl, s.print_dbg_info);
        set_num(adv, "max_pending_connections", &mut s.max_pending_conns);
        set_num(adv, "max_concurrent_threads", &mut s.max_concur_threads);
        set_num(adv, "max_allowed_rulesets", &mut s.max_allowed_rulesets);
        set_num(adv, "max_allowed_rules", &mut s.max_allowed_rules);
        set_num(adv, "max_allowed_download_size", &mut s.max_allowed_download_size);
        apply_cache_settings(adv, s);
        set_bool(adv, "async_fetch_ruleset", &mut s.async_fetch_ruleset);
        set_bool(adv, "skip_failed_links", &mut s.skip_failed_links);
    }
}

fn apply_cache_settings(adv: &Table, s: &mut Settings) {
    let enable_cache = adv
        .get("enable_cache")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if enable_cache {
        set_num(adv, "cache_subscription", &mut s.cache_subscription);
        set_num(adv, "cache_config", &mut s.cache_config);
        set_num(adv, "cache_ruleset", &mut s.cache_ruleset);
        set_bool(adv, "serve_cache_on_fetch_fail", &mut s.serve_cache_on_fetch_fail);
    } else {
        s.cache_subscription = 0;
        s.cache_config = 0;
        s.cache_ruleset = 0;
        s.serve_cache_on_fetch_fail = false;
    }
}

/// Parses a TOML preference document (`pref.toml`) into [`Settings`].
pub fn read_toml_conf(content: &str, pref_path: &str) -> SubResult<Settings> {
    let root: Table = toml::from_str(content).map_err(|e| SubError::Config(e.to_string()))?;
    if !root.contains_key("common") {
        return Err(SubError::Config("TOML missing [common] table".into()));
    }
    let mut s = Settings {
        pref_path: pref_path.to_string(),
        ..Settings::default()
    };
    apply_common_and_pref(&root, &mut s);
    apply_remaining_sections(&root, &mut s);
    Ok(s)
}

/// Parses an external TOML configuration (`[custom]`, `[[custom_groups]]`, etc.).
///
/// Enforces `settings.api_mode` as `scope_limit` on all imported snippet files,
/// fixing the C++ `loadExternalTOML()` path traversal vulnerability.
pub fn load_external_toml(content: &str, settings: &Settings) -> SubResult<ExternalConfig> {
    let root: Table = toml::from_str(content).map_err(|e| SubError::Config(e.to_string()))?;
    let sec = root
        .get("custom")
        .and_then(Value::as_table)
        .ok_or_else(|| SubError::Config("TOML missing [custom] table".into()))?;
    let scope = settings.api_mode;
    let mut ext = ExternalConfig::default();

    set_bool(sec, "enable_rule_generator", &mut ext.enable_rule_generator);
    set_bool(sec, "overwrite_original_rules", &mut ext.overwrite_original_rules);
    set_str(sec, "clash_rule_base", &mut ext.clash_rule_base);
    set_str(sec, "surge_rule_base", &mut ext.surge_rule_base);
    set_str(sec, "surfboard_rule_base", &mut ext.surfboard_rule_base);
    set_str(sec, "mellow_rule_base", &mut ext.mellow_rule_base);
    set_str(sec, "quan_rule_base", &mut ext.quan_rule_base);
    set_str(sec, "quanx_rule_base", &mut ext.quanx_rule_base);
    set_str(sec, "loon_rule_base", &mut ext.loon_rule_base);
    set_str(sec, "sssub_rule_base", &mut ext.sssub_rule_base);
    set_str(sec, "singbox_rule_base", &mut ext.singbox_rule_base);
    set_tribool(sec, "add_emoji", &mut ext.add_emoji);
    set_tribool(sec, "remove_old_emoji", &mut ext.remove_old_emoji);
    if let Some(v) = get_str_vec(sec, "include_remarks") {
        ext.include = v;
    }
    if let Some(v) = get_str_vec(sec, "exclude_remarks") {
        ext.exclude = v;
    }

    let tpl_args = root.get("template_args").and_then(Value::as_array);
    for (k, v) in read_kv_entries(tpl_args, "key", "value") {
        ext.local_vars.insert(k, v);
    }
    ext.custom_proxy_group = read_imported_array(&root, "custom_groups", scope)
        .iter()
        .filter_map(parse_group)
        .collect();
    let rs_arr = read_imported_array(&root, "rulesets", scope);
    if settings.max_allowed_rulesets > 0 && rs_arr.len() > settings.max_allowed_rulesets {
        return Err(SubError::Config(
            "ruleset count in external config exceeded max_allowed_rulesets".into(),
        ));
    }
    ext.surge_ruleset = rs_arr.iter().filter_map(parse_ruleset).collect();
    ext.emoji = read_imported_array(&root, "emoji", scope)
        .iter()
        .filter_map(parse_regmatch)
        .collect();
    ext.rename = read_imported_array(&root, "rename_node", scope)
        .iter()
        .filter_map(parse_regmatch)
        .collect();
    Ok(ext)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::TriBool;

    #[test]
    fn parses_example_toml_and_fixes_bugs() {
        let pref = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/pref.example.toml")).unwrap();
        let s = read_toml_conf(&pref, "pref.toml").unwrap();
        assert_eq!(s.template_path, "templates");
        assert_eq!(s.listen_port, 25500);
        assert_eq!(s.log_level, "verbose");

        let cache_toml = "version = 1\n[common]\napi_mode = true\n[advanced]\nenable_cache = true\nserve_cache_on_fetch_fail = true\n";
        let sc = read_toml_conf(cache_toml, "pref.toml").unwrap();
        assert!(sc.serve_cache_on_fetch_fail);

        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("groups.toml");
        std::fs::write(&outside, "[[custom_groups]]\nname=\"LEAK\"\ntype=\"select\"\nrule=[\".*\"]\n").unwrap();
        let custom = format!(
            "version = 1\n[custom]\nenable_rule_generator = true\n[[custom_groups]]\nname = \"P\"\ntype = \"select\"\nrule = [\".*\"]\ndisable_udp = true\n[[custom_groups]]\nimport = \"{}\"\n[[template_args]]\nkey = \"clash.dns.port\"\nvalue = \"5353\"\n[[template_args]]\nkey = \"clash.flag\"\nvalue = true\n[[rulesets]]\ngroup = \"DIRECT\"\nruleset = \"[]GEOIP,CN\"\n",
            outside.display()
        );
        let ext = load_external_toml(&custom, &sc).unwrap();
        assert_eq!(ext.local_vars.get("clash.dns.port").map(String::as_str), Some("5353"));
        assert_eq!(ext.local_vars.get("clash.flag").map(String::as_str), Some("true"));
        assert_eq!(ext.custom_proxy_group.len(), 1);
        assert_eq!(ext.custom_proxy_group[0].disable_udp, TriBool::True);
        assert_eq!(ext.surge_ruleset[0].url, "[]GEOIP,CN");
    }
}
