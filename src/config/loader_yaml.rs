//! YAML configuration loader mirroring `readYAMLConf()` and `loadExternalYAML()`.
//!
//! Fixes the C++ bug where `rename_node` was read outside `if (node["node_pref"])`,
//! using whatever section happened to be bound previously.

mod items;

use yaml_rust2::{Yaml, YamlLoader};

use crate::config::import::normalize_log_level;
use crate::config::{ExternalConfig, Settings};
use crate::error::{SubError, SubResult};
use crate::model::RulesetConfig;

use items::{
    get, get_str_vec, load_kv_seq, read_groups, read_regex_list, read_rulesets, set_bool, set_num,
    set_str, set_tribool, yaml_to_string,
};

fn apply_common_and_pref(doc: &Yaml, s: &mut Settings) {
    if let Some(sec) = get(doc, "common") {
        set_bool(sec, "api_mode", &mut s.api_mode);
        set_str(sec, "api_access_token", &mut s.access_token);
        if let Some(urls) = get_str_vec(sec, "default_url") {
            s.default_urls = urls.join("|");
        }
        set_tribool(sec, "enable_insert", &mut s.enable_insert);
        if let Some(urls) = get_str_vec(sec, "insert_url") {
            s.insert_urls = urls.join("|");
        }
        set_bool(sec, "prepend_insert_url", &mut s.prepend_insert);
        if let Some(v) = get_str_vec(sec, "exclude_remarks") {
            s.exclude_remarks = v;
        }
        if let Some(v) = get_str_vec(sec, "include_remarks") {
            s.include_remarks = v;
        }
        let enable_filter = get(sec, "enable_filter")
            .and_then(Yaml::as_bool)
            .unwrap_or(false);
        s.filter_script = if enable_filter {
            get(sec, "filter_script")
                .and_then(yaml_to_string)
                .unwrap_or_default()
        } else {
            String::new()
        };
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
        set_str(sec, "default_external_config", &mut s.default_ext_config);
        set_bool(sec, "append_proxy_type", &mut s.append_type);
        set_str(sec, "proxy_config", &mut s.proxy_config);
        set_str(sec, "proxy_ruleset", &mut s.proxy_ruleset);
        set_str(sec, "proxy_subscription", &mut s.proxy_subscription);
        set_bool(sec, "reload_conf_on_request", &mut s.reload_conf_on_request);
    }
    if let Some(sec) = get(doc, "userinfo") {
        if let Some(n) = get(sec, "stream_rule") {
            s.stream_node_rules = read_regex_list(n, '|', false);
        }
        if let Some(n) = get(sec, "time_rule") {
            s.time_node_rules = read_regex_list(n, '|', false);
        }
    }
    if let Some(sec) = get(doc, "node_pref") {
        set_tribool(sec, "udp_flag", &mut s.udp_flag);
        set_tribool(sec, "tcp_fast_open_flag", &mut s.tfo_flag);
        set_tribool(sec, "skip_cert_verify_flag", &mut s.skip_cert_verify);
        set_tribool(sec, "tls13_flag", &mut s.tls13_flag);
        set_bool(sec, "sort_flag", &mut s.enable_sort);
        set_str(sec, "sort_script", &mut s.sort_script);
        set_bool(sec, "filter_deprecated_nodes", &mut s.filter_deprecated);
        set_bool(sec, "append_sub_userinfo", &mut s.append_userinfo);
        set_bool(sec, "clash_use_new_field_name", &mut s.clash_use_new_field);
        set_str(sec, "clash_proxies_style", &mut s.clash_proxies_style);
        set_str(sec, "clash_proxy_groups_style", &mut s.clash_proxy_groups_style);
        set_bool(sec, "singbox_add_clash_modes", &mut s.singbox_add_clash_modes);
        if let Some(n) = get(sec, "rename_node") {
            s.renames = read_regex_list(n, '@', false);
        }
    }
}

fn apply_remaining_sections(doc: &Yaml, s: &mut Settings) {
    if let Some(sec) = get(doc, "managed_config") {
        set_bool(sec, "write_managed_config", &mut s.write_managed_config);
        set_str(sec, "managed_config_prefix", &mut s.managed_config_prefix);
        set_num(sec, "config_update_interval", &mut s.update_interval);
        set_bool(sec, "config_update_strict", &mut s.update_strict);
        set_str(sec, "quanx_device_id", &mut s.quanx_dev_id);
    }
    if let Some(sec) = get(doc, "surge_external_proxy") {
        set_str(sec, "surge_ssr_path", &mut s.surge_ssr_path);
        set_bool(sec, "resolve_hostname", &mut s.surge_resolve_hostname);
    }
    if let Some(sec) = get(doc, "emojis") {
        set_bool(sec, "add_emoji", &mut s.add_emoji);
        set_bool(sec, "remove_old_emoji", &mut s.remove_emoji);
        if let Some(n) = get(sec, "rules") {
            s.emojis = read_regex_list(n, ',', false);
        }
    }
    if let Some(sec) = get(doc, "rulesets").or_else(|| get(doc, "ruleset")) {
        set_bool(sec, "enabled", &mut s.enable_rule_gen);
        if s.enable_rule_gen {
            set_bool(sec, "overwrite_original_rules", &mut s.overwrite_original_rules);
            set_bool(sec, "update_ruleset_on_request", &mut s.update_ruleset_on_request);
            if let Some(n) = get(sec, "rulesets").or_else(|| get(sec, "surge_ruleset")) {
                let lines = read_rulesets(n, false);
                s.custom_rulesets = lines
                    .iter()
                    .filter_map(|l| RulesetConfig::from_ini(l))
                    .collect();
            }
        } else {
            s.overwrite_original_rules = false;
            s.update_ruleset_on_request = false;
        }
    }
    if let Some(sec) = get(doc, "proxy_groups").or_else(|| get(doc, "proxy_group")) {
        if let Some(n) = get(sec, "custom_proxy_group") {
            s.custom_proxy_groups = read_groups(n, false);
        }
    }
    if let Some(sec) = get(doc, "template") {
        if let Some(p) = get(sec, "template_path").and_then(yaml_to_string) {
            if !p.trim().is_empty() {
                s.template_path = p;
            }
        }
        if let Some(g) = get(sec, "globals") {
            s.template_vars = load_kv_seq(g, "key", "value").into_iter().collect();
        }
    }
    if let Some(a) = get(doc, "aliases") {
        s.aliases = load_kv_seq(a, "uri", "target").into_iter().collect();
    }
    if let Some(sec) = get(doc, "server") {
        set_str(sec, "listen", &mut s.listen_address);
        set_num(sec, "port", &mut s.listen_port);
        set_str(sec, "serve_file_root", &mut s.serve_file_root);
    }
    if let Some(sec) = get(doc, "advanced") {
        set_bool(sec, "print_debug_info", &mut s.print_dbg_info);
        let raw_lvl = get(sec, "log_level")
            .and_then(yaml_to_string)
            .unwrap_or_default();
        s.log_level = normalize_log_level(&raw_lvl, s.print_dbg_info);
        set_num(sec, "max_pending_connections", &mut s.max_pending_conns);
        set_num(sec, "max_concurrent_threads", &mut s.max_concur_threads);
        set_num(sec, "max_allowed_rulesets", &mut s.max_allowed_rulesets);
        set_num(sec, "max_allowed_rules", &mut s.max_allowed_rules);
        set_num(sec, "max_allowed_download_size", &mut s.max_allowed_download_size);
        apply_cache_settings(sec, s);
        set_bool(sec, "async_fetch_ruleset", &mut s.async_fetch_ruleset);
        set_bool(sec, "skip_failed_links", &mut s.skip_failed_links);
    }
}

fn apply_cache_settings(sec: &Yaml, s: &mut Settings) {
    let Some(enabled) = get(sec, "enable_cache").and_then(Yaml::as_bool) else {
        return;
    };
    if enabled {
        set_num(sec, "cache_subscription", &mut s.cache_subscription);
        set_num(sec, "cache_config", &mut s.cache_config);
        set_num(sec, "cache_ruleset", &mut s.cache_ruleset);
        set_bool(sec, "serve_cache_on_fetch_fail", &mut s.serve_cache_on_fetch_fail);
    } else {
        s.cache_subscription = 0;
        s.cache_config = 0;
        s.cache_ruleset = 0;
        s.serve_cache_on_fetch_fail = false;
    }
}

/// Parses a YAML preference document (`pref.yml`) into [`Settings`].
pub fn read_yaml_conf(content: &str, pref_path: &str) -> SubResult<Settings> {
    let docs = YamlLoader::load_from_str(content).map_err(|e| SubError::Config(e.to_string()))?;
    let doc = docs
        .first()
        .ok_or_else(|| SubError::Config("empty YAML document".into()))?;
    if get(doc, "common").and_then(Yaml::as_hash).is_none() {
        return Err(SubError::Config("YAML missing common mapping".into()));
    }
    let mut s = Settings {
        pref_path: pref_path.to_string(),
        ..Settings::default()
    };
    apply_common_and_pref(doc, &mut s);
    apply_remaining_sections(doc, &mut s);
    Ok(s)
}

/// Parses an external YAML configuration (`custom:` mapping and `template_args`).
pub fn load_external_yaml(content: &str, settings: &Settings) -> SubResult<ExternalConfig> {
    let docs = YamlLoader::load_from_str(content).map_err(|e| SubError::Config(e.to_string()))?;
    let doc = docs
        .first()
        .ok_or_else(|| SubError::Config("empty YAML document".into()))?;
    let sec = get(doc, "custom")
        .filter(|v| v.as_hash().is_some())
        .ok_or_else(|| SubError::Config("YAML missing custom mapping".into()))?;
    let scope = settings.api_mode;
    let mut ext = ExternalConfig::default();

    set_str(sec, "clash_rule_base", &mut ext.clash_rule_base);
    set_str(sec, "surge_rule_base", &mut ext.surge_rule_base);
    set_str(sec, "surfboard_rule_base", &mut ext.surfboard_rule_base);
    set_str(sec, "mellow_rule_base", &mut ext.mellow_rule_base);
    set_str(sec, "quan_rule_base", &mut ext.quan_rule_base);
    set_str(sec, "quanx_rule_base", &mut ext.quanx_rule_base);
    set_str(sec, "loon_rule_base", &mut ext.loon_rule_base);
    set_str(sec, "sssub_rule_base", &mut ext.sssub_rule_base);
    set_str(sec, "singbox_rule_base", &mut ext.singbox_rule_base);
    set_bool(sec, "enable_rule_generator", &mut ext.enable_rule_generator);
    set_bool(sec, "overwrite_original_rules", &mut ext.overwrite_original_rules);

    if let Some(n) = get(sec, "proxy_groups").or_else(|| get(sec, "custom_proxy_group")) {
        ext.custom_proxy_group = read_groups(n, scope);
    }
    if let Some(n) = get(sec, "rulesets").or_else(|| get(sec, "surge_ruleset")) {
        let lines = read_rulesets(n, scope);
        if settings.max_allowed_rulesets > 0 && lines.len() > settings.max_allowed_rulesets {
            return Err(SubError::Config(
                "ruleset count in external config exceeded max_allowed_rulesets".into(),
            ));
        }
        ext.surge_ruleset = lines
            .iter()
            .filter_map(|l| RulesetConfig::from_ini(l))
            .collect();
    }
    if let Some(n) = get(sec, "rename_node") {
        ext.rename = read_regex_list(n, '@', scope);
    }
    set_tribool(sec, "add_emoji", &mut ext.add_emoji);
    set_tribool(sec, "remove_old_emoji", &mut ext.remove_old_emoji);
    if let Some(n) = get(sec, "emojis").or_else(|| get(sec, "emoji")) {
        ext.emoji = read_regex_list(n, ',', scope);
    }
    if let Some(v) = get_str_vec(sec, "include_remarks") {
        ext.include = v;
    }
    if let Some(v) = get_str_vec(sec, "exclude_remarks") {
        ext.exclude = v;
    }
    if let Some(args) = get(doc, "template_args").or_else(|| get(sec, "template_args")) {
        for (k, v) in load_kv_seq(args, "key", "value") {
            ext.local_vars.insert(k, v);
        }
    }
    Ok(ext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_example_yaml_and_rename_node_fix() {
        let pref = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/pref.example.yml")).unwrap();
        let s = read_yaml_conf(&pref, "pref.yml").unwrap();
        assert_eq!(s.listen_port, 25500);
        assert_eq!(s.template_path, "templates");
        assert_eq!(s.template_vars.get("clash.http_port").map(String::as_str), Some("7890"));
        assert!(s.renames.is_empty());

        let with_rename = pref.replace(
            "  - {import: snippets/rename_node.txt}",
            "  - {match: \"HK\", replace: \"HongKong\"}",
        );
        let s2 = read_yaml_conf(&with_rename, "pref.yml").unwrap();
        assert_eq!(s2.renames.len(), 1);
        assert_eq!(s2.renames[0].replace, "HongKong");

        let ext_raw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/base/config/example_external_config.yml")).unwrap();
        let ext = load_external_yaml(&ext_raw, &s).unwrap();
        assert!(!ext.enable_rule_generator);
        assert_eq!(ext.clash_rule_base, "base/forcerule.yml");
    }
}
