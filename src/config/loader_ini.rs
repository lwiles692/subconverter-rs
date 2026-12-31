//! INI configuration loader mirroring `readConf()` and `loadExternalConfig()` INI paths.
//!
//! Supports all preference sections (`[common]`, `[userinfo]`, `[node_pref]`,
//! `[managed_config]`, `[surge_external_proxy]`, `[emojis]`,
//! `[rulesets]`/`[ruleset]`, `[proxy_groups]`/`[clash_proxy_group]`,
//! `[template]`, `[aliases]`, `[server]`, `[advanced]`) and external config
//! overrides (`[custom]`, `[template]`).

use crate::config::import::{import_items, normalize_log_level, parse_regmatch_ini};
use crate::config::{ExternalConfig, Settings};
use crate::error::{SubError, SubResult};
use crate::model::{ProxyGroupConfig, RulesetConfig};
use crate::utils::ini_reader::IniReader;
use crate::utils::TriBool;

fn get_opt_str(ini: &IniReader, sec: &str, key: &str, target: &mut String) {
    ini.get_if_exist(sec, key, target);
}

fn get_opt_bool(ini: &IniReader, sec: &str, key: &str, target: &mut bool) {
    if ini.item_exist(sec, key) {
        *target = ini.get_bool(sec, key, *target);
    }
}

fn get_opt_num<T: std::str::FromStr>(ini: &IniReader, sec: &str, key: &str, target: &mut T) {
    if ini.item_exist(sec, key) {
        if let Ok(v) = ini.get(sec, key).trim().parse::<T>() {
            *target = v;
        }
    }
}

fn get_opt_tribool(ini: &IniReader, sec: &str, key: &str, target: &mut TriBool) {
    if ini.item_exist(sec, key) {
        *target = TriBool::parse(&ini.get(sec, key));
    }
}

fn load_common(ini: &IniReader, s: &mut Settings) {
    let sec = "common";
    get_opt_bool(ini, sec, "api_mode", &mut s.api_mode);
    get_opt_str(ini, sec, "api_access_token", &mut s.access_token);
    get_opt_str(ini, sec, "default_url", &mut s.default_urls);
    get_opt_tribool(ini, sec, "enable_insert", &mut s.enable_insert);
    get_opt_str(ini, sec, "insert_url", &mut s.insert_urls);
    get_opt_bool(ini, sec, "prepend_insert_url", &mut s.prepend_insert);
    if ini.item_prefix_exist(sec, "exclude_remarks") {
        s.exclude_remarks = ini.get_all(sec, "exclude_remarks");
    }
    if ini.item_prefix_exist(sec, "include_remarks") {
        s.include_remarks = ini.get_all(sec, "include_remarks");
    }
    s.filter_script = if ini.get_bool(sec, "enable_filter", false) {
        ini.get(sec, "filter_script")
    } else {
        String::new()
    };
    get_opt_str(ini, sec, "base_path", &mut s.base_path);
    get_opt_str(ini, sec, "clash_rule_base", &mut s.clash_base);
    get_opt_str(ini, sec, "surge_rule_base", &mut s.surge_base);
    get_opt_str(ini, sec, "surfboard_rule_base", &mut s.surfboard_base);
    get_opt_str(ini, sec, "mellow_rule_base", &mut s.mellow_base);
    get_opt_str(ini, sec, "quan_rule_base", &mut s.quan_base);
    get_opt_str(ini, sec, "quanx_rule_base", &mut s.quanx_base);
    get_opt_str(ini, sec, "loon_rule_base", &mut s.loon_base);
    get_opt_str(ini, sec, "sssub_rule_base", &mut s.sssub_base);
    get_opt_str(ini, sec, "singbox_rule_base", &mut s.singbox_base);
    get_opt_str(ini, sec, "default_external_config", &mut s.default_ext_config);
    get_opt_bool(ini, sec, "append_proxy_type", &mut s.append_type);
    get_opt_str(ini, sec, "proxy_config", &mut s.proxy_config);
    get_opt_str(ini, sec, "proxy_ruleset", &mut s.proxy_ruleset);
    get_opt_str(ini, sec, "proxy_subscription", &mut s.proxy_subscription);
    get_opt_bool(ini, sec, "reload_conf_on_request", &mut s.reload_conf_on_request);
}

fn load_node_and_userinfo(ini: &IniReader, s: &mut Settings) {
    if ini.section_exist("surge_external_proxy") {
        get_opt_str(ini, "surge_external_proxy", "surge_ssr_path", &mut s.surge_ssr_path);
        get_opt_bool(
            ini,
            "surge_external_proxy",
            "resolve_hostname",
            &mut s.surge_resolve_hostname,
        );
    }
    if ini.section_exist("node_pref") {
        let sec = "node_pref";
        get_opt_tribool(ini, sec, "udp_flag", &mut s.udp_flag);
        get_opt_tribool(ini, sec, "tcp_fast_open_flag", &mut s.tfo_flag);
        get_opt_tribool(ini, sec, "skip_cert_verify_flag", &mut s.skip_cert_verify);
        get_opt_tribool(ini, sec, "tls13_flag", &mut s.tls13_flag);
        get_opt_bool(ini, sec, "sort_flag", &mut s.enable_sort);
        get_opt_str(ini, sec, "sort_script", &mut s.sort_script);
        get_opt_bool(ini, sec, "filter_deprecated_nodes", &mut s.filter_deprecated);
        get_opt_bool(ini, sec, "append_sub_userinfo", &mut s.append_userinfo);
        get_opt_bool(ini, sec, "clash_use_new_field_name", &mut s.clash_use_new_field);
        get_opt_str(ini, sec, "clash_proxies_style", &mut s.clash_proxies_style);
        get_opt_str(ini, sec, "clash_proxy_groups_style", &mut s.clash_proxy_groups_style);
        get_opt_bool(ini, sec, "singbox_add_clash_modes", &mut s.singbox_add_clash_modes);
        if ini.item_prefix_exist(sec, "rename_node") {
            let mut arr = ini.get_all(sec, "rename_node");
            import_items(&mut arr, false);
            s.renames = arr.iter().map(|l| parse_regmatch_ini(l, '@')).collect();
        }
    }
    if ini.section_exist("userinfo") {
        if ini.item_prefix_exist("userinfo", "stream_rule") {
            let mut arr = ini.get_all("userinfo", "stream_rule");
            import_items(&mut arr, false);
            s.stream_node_rules = arr.iter().map(|l| parse_regmatch_ini(l, '|')).collect();
        }
        if ini.item_prefix_exist("userinfo", "time_rule") {
            let mut arr = ini.get_all("userinfo", "time_rule");
            import_items(&mut arr, false);
            s.time_node_rules = arr.iter().map(|l| parse_regmatch_ini(l, '|')).collect();
        }
    }
}

fn load_rules_groups_and_tpl(ini: &IniReader, s: &mut Settings) {
    if ini.section_exist("managed_config") {
        let sec = "managed_config";
        get_opt_bool(ini, sec, "write_managed_config", &mut s.write_managed_config);
        get_opt_str(ini, sec, "managed_config_prefix", &mut s.managed_config_prefix);
        get_opt_num(ini, sec, "config_update_interval", &mut s.update_interval);
        get_opt_bool(ini, sec, "config_update_strict", &mut s.update_strict);
        get_opt_str(ini, sec, "quanx_device_id", &mut s.quanx_dev_id);
    }
    if ini.section_exist("emojis") {
        get_opt_bool(ini, "emojis", "add_emoji", &mut s.add_emoji);
        get_opt_bool(ini, "emojis", "remove_old_emoji", &mut s.remove_emoji);
        if ini.item_prefix_exist("emojis", "rule") {
            let mut arr = ini.get_all("emojis", "rule");
            import_items(&mut arr, false);
            s.emojis = arr.iter().map(|l| parse_regmatch_ini(l, ',')).collect();
        }
    }
    let rs_sec = if ini.section_exist("rulesets") { "rulesets" } else { "ruleset" };
    if ini.section_exist(rs_sec) {
        s.enable_rule_gen = ini.get_bool(rs_sec, "enabled", s.enable_rule_gen);
        if s.enable_rule_gen {
            get_opt_bool(ini, rs_sec, "overwrite_original_rules", &mut s.overwrite_original_rules);
            get_opt_bool(ini, rs_sec, "update_ruleset_on_request", &mut s.update_ruleset_on_request);
            let key = if ini.item_prefix_exist(rs_sec, "ruleset") { "ruleset" } else { "surge_ruleset" };
            let mut arr = ini.get_all(rs_sec, key);
            import_items(&mut arr, false);
            s.custom_rulesets = arr.iter().filter_map(|l| RulesetConfig::from_ini(l)).collect();
        } else {
            s.overwrite_original_rules = false;
            s.update_ruleset_on_request = false;
        }
    }
    let grp_sec = if ini.section_exist("proxy_groups") {
        "proxy_groups"
    } else {
        "clash_proxy_group"
    };
    if ini.item_prefix_exist(grp_sec, "custom_proxy_group") {
        let mut arr = ini.get_all(grp_sec, "custom_proxy_group");
        import_items(&mut arr, false);
        s.custom_proxy_groups = arr.iter().filter_map(|l| ProxyGroupConfig::from_ini(l)).collect();
    }
    if ini.section_exist("template") {
        let tpl_path = ini.get("template", "template_path");
        if !tpl_path.trim().is_empty() {
            s.template_path = tpl_path;
        }
        s.template_vars.clear();
        for (k, v) in ini.get_items("template") {
            if k != "template_path" {
                s.template_vars.insert(k, v);
            }
        }
    }
    s.template_vars
        .insert("managed_config_prefix".to_string(), s.managed_config_prefix.clone());
}

fn load_aliases_server_advanced(ini: &IniReader, s: &mut Settings) {
    if ini.section_exist("aliases") {
        s.aliases.clear();
        for (k, v) in ini.get_items("aliases") {
            s.aliases.insert(k, v);
        }
    }
    if ini.section_exist("server") {
        get_opt_str(ini, "server", "listen", &mut s.listen_address);
        get_opt_num(ini, "server", "port", &mut s.listen_port);
        get_opt_str(ini, "server", "serve_file_root", &mut s.serve_file_root);
    }
    if !ini.section_exist("advanced") {
        return;
    }
    let sec = "advanced";
    get_opt_bool(ini, sec, "print_debug_info", &mut s.print_dbg_info);
    let raw_level = ini.get(sec, "log_level");
    s.log_level = normalize_log_level(&raw_level, s.print_dbg_info);
    get_opt_num(ini, sec, "max_pending_connections", &mut s.max_pending_conns);
    get_opt_num(ini, sec, "max_concurrent_threads", &mut s.max_concur_threads);
    get_opt_num(ini, sec, "max_allowed_rulesets", &mut s.max_allowed_rulesets);
    get_opt_num(ini, sec, "max_allowed_rules", &mut s.max_allowed_rules);
    get_opt_num(ini, sec, "max_allowed_download_size", &mut s.max_allowed_download_size);
    if ini.item_exist(sec, "enable_cache") {
        if ini.get_bool(sec, "enable_cache", false) {
            get_opt_num(ini, sec, "cache_subscription", &mut s.cache_subscription);
            get_opt_num(ini, sec, "cache_config", &mut s.cache_config);
            get_opt_num(ini, sec, "cache_ruleset", &mut s.cache_ruleset);
            get_opt_bool(ini, sec, "serve_cache_on_fetch_fail", &mut s.serve_cache_on_fetch_fail);
        } else {
            s.cache_subscription = 0;
            s.cache_config = 0;
            s.cache_ruleset = 0;
            s.serve_cache_on_fetch_fail = false;
        }
    }
    get_opt_bool(ini, sec, "async_fetch_ruleset", &mut s.async_fetch_ruleset);
    get_opt_bool(ini, sec, "skip_failed_links", &mut s.skip_failed_links);
}

/// Parses an INI preference document (`pref.ini`) into [`Settings`].
pub fn read_ini_conf(content: &str, pref_path: &str) -> SubResult<Settings> {
    let mut ini = IniReader::new();
    ini.allow_dup_section_titles = true;
    ini.parse(content).map_err(SubError::Config)?;

    let mut s = Settings {
        pref_path: pref_path.to_string(),
        ..Settings::default()
    };
    load_common(&ini, &mut s);
    load_node_and_userinfo(&ini, &mut s);
    load_rules_groups_and_tpl(&ini, &mut s);
    load_aliases_server_advanced(&ini, &mut s);
    Ok(s)
}

/// Parses an external INI configuration (`[custom]` and `[template]`).
pub fn load_external_ini(content: &str, settings: &Settings) -> SubResult<ExternalConfig> {
    let mut ini = IniReader::new();
    ini.allow_dup_section_titles = true;
    ini.store_isolated_line = true;
    ini.isolated_items_section = "custom".to_string();
    ini.parse(content).map_err(SubError::Config)?;

    let scope = settings.api_mode;
    let sec = "custom";
    let mut ext = ExternalConfig::default();

    if ini.item_prefix_exist(sec, "custom_proxy_group") {
        let mut arr = ini.get_all(sec, "custom_proxy_group");
        import_items(&mut arr, scope);
        ext.custom_proxy_group = arr.iter().filter_map(|l| ProxyGroupConfig::from_ini(l)).collect();
    }
    let rs_key = if ini.item_prefix_exist(sec, "ruleset") {
        "ruleset"
    } else {
        "surge_ruleset"
    };
    if ini.item_prefix_exist(sec, rs_key) {
        let mut arr = ini.get_all(sec, rs_key);
        import_items(&mut arr, scope);
        if settings.max_allowed_rulesets > 0 && arr.len() > settings.max_allowed_rulesets {
            return Err(SubError::Config(
                "ruleset count in external config exceeded max_allowed_rulesets".into(),
            ));
        }
        ext.surge_ruleset = arr.iter().filter_map(|l| RulesetConfig::from_ini(l)).collect();
    }

    get_opt_str(&ini, sec, "clash_rule_base", &mut ext.clash_rule_base);
    get_opt_str(&ini, sec, "surge_rule_base", &mut ext.surge_rule_base);
    get_opt_str(&ini, sec, "surfboard_rule_base", &mut ext.surfboard_rule_base);
    get_opt_str(&ini, sec, "mellow_rule_base", &mut ext.mellow_rule_base);
    get_opt_str(&ini, sec, "quan_rule_base", &mut ext.quan_rule_base);
    get_opt_str(&ini, sec, "quanx_rule_base", &mut ext.quanx_rule_base);
    get_opt_str(&ini, sec, "loon_rule_base", &mut ext.loon_rule_base);
    get_opt_str(&ini, sec, "sssub_rule_base", &mut ext.sssub_rule_base);
    get_opt_str(&ini, sec, "singbox_rule_base", &mut ext.singbox_rule_base);
    get_opt_bool(&ini, sec, "overwrite_original_rules", &mut ext.overwrite_original_rules);
    get_opt_bool(&ini, sec, "enable_rule_generator", &mut ext.enable_rule_generator);

    if ini.item_prefix_exist(sec, "rename") {
        let mut arr = ini.get_all(sec, "rename");
        import_items(&mut arr, scope);
        ext.rename = arr.iter().map(|l| parse_regmatch_ini(l, '@')).collect();
    }
    get_opt_tribool(&ini, sec, "add_emoji", &mut ext.add_emoji);
    get_opt_tribool(&ini, sec, "remove_old_emoji", &mut ext.remove_old_emoji);
    if ini.item_prefix_exist(sec, "emoji") {
        let mut arr = ini.get_all(sec, "emoji");
        import_items(&mut arr, scope);
        ext.emoji = arr.iter().map(|l| parse_regmatch_ini(l, ',')).collect();
    }
    if ini.item_prefix_exist(sec, "include_remarks") {
        ext.include = ini.get_all(sec, "include_remarks");
    }
    if ini.item_prefix_exist(sec, "exclude_remarks") {
        ext.exclude = ini.get_all(sec, "exclude_remarks");
    }
    if ini.section_exist("template") {
        for (k, v) in ini.get_items("template") {
            ext.local_vars.insert(k, v);
        }
    }
    Ok(ext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_ini_files() {
        let pref = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/pref.example.ini")).unwrap();
        let s = read_ini_conf(&pref, "pref.ini").unwrap();
        assert_eq!(s.listen_address, "0.0.0.0");
        assert_eq!(s.listen_port, 25500);
        assert_eq!(s.template_path, "templates");
        assert_eq!(s.template_vars.get("clash.http_port").map(String::as_str), Some("7890"));
        assert!(s.aliases.contains_key("/clash"));
        assert_eq!(s.stream_node_rules.len(), 5);
        assert_eq!(s.stream_node_rules[0].replace, "total=$2&left=$1");

        let ext_raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/config/example_external_config.ini")).unwrap();
        let ext = load_external_ini(&ext_raw, &s).unwrap();
        assert!(!ext.enable_rule_generator);
        assert_eq!(ext.clash_rule_base, "base/forcerule.yml");
    }
}
