//! External config resolution, ruleset refresh, and option-building helpers for `/sub`.

use std::collections::BTreeMap;

use axum::http::StatusCode;

use crate::config::import::import_items;
use crate::config::{load_external_config, Settings};
use crate::generator::{ExtraSettings, ParseSettings, TemplateArgs};
use crate::model::{Proxy, ProxyGroupConfig, RulesetConfig, RulesetContent};
use crate::server::endpoints_sub::add_nodes::{add_nodes, NodeFetchEnv};
use crate::server::endpoints_sub::export::BasePaths;
use crate::server::endpoints_sub::ua_and_params::get_arg;
use crate::server::endpoints_sub::SubOutput;
use crate::server::webget::{fetch_with_headers, parse_proxy, refresh_ruleset_list, FetchCache, FetchOptions};
use crate::server::SharedState;
use crate::utils::base64::url_safe_base64_decode;
use crate::utils::file::file_exist;
use crate::utils::network::is_link;
use crate::utils::TriBool;

/// Mutable conversion configuration assembled before node fetching and export.
pub struct SubConfig {
    pub bases: BasePaths,
    pub groups: Vec<ProxyGroupConfig>,
    pub ruleset_cfgs: Vec<RulesetConfig>,
    pub includes: Vec<String>,
    pub excludes: Vec<String>,
    pub add_emoji: TriBool,
    pub remove_emoji: TriBool,
}

/// Splits pipe-delimited subscription URLs, expands `!!import:` entries, and trims items.
pub fn split_non_empty_urls(raw: &str) -> Vec<String> {
    let mut urls: Vec<String> = raw
        .split('|')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    import_items(&mut urls, true);
    urls.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Loads a batch of pipe-delimited URLs with sequential group IDs.
pub async fn load_url_batch(
    raw_urls: &str,
    start_group_id: i32,
    step: i32,
    skip_failed: bool,
    nodes: &mut Vec<Proxy>,
    parse_set: &mut ParseSettings,
    fetch_env: &NodeFetchEnv,
) -> Result<(), SubOutput> {
    let mut gid = start_group_id;
    for link in split_non_empty_urls(raw_urls) {
        if !add_nodes(&link, nodes, gid, parse_set, fetch_env).await && !skip_failed {
            return Err(SubOutput::text(
                StatusCode::BAD_REQUEST,
                format!("The following link doesn't contain any valid node info: {link}"),
            ));
        }
        gid += step;
    }
    Ok(())
}

/// Copies query args into template `request_params`, stripping sensitive `token`.
pub fn build_request_params(args: &[(String, String)], target: &str, surge_ver: i32) -> BTreeMap<String, String> {
    let mut req_params = BTreeMap::new();
    for (k, v) in args {
        if k != "token" {
            req_params.insert(k.clone(), v.clone());
        }
    }
    req_params.insert("target".to_string(), target.to_string());
    req_params.insert("ver".to_string(), surge_ver.to_string());
    req_params
}

/// Constructs [`ExtraSettings`] from query parameters and server defaults.
pub fn build_extra_settings(
    args: &[(String, String)],
    settings: &Settings,
    target: &str,
    clash_new_field: TriBool,
    authorized: bool,
) -> ExtraSettings {
    let mut expand = TriBool::parse(get_arg(args, "expand"));
    let script_flag = TriBool::parse(get_arg(args, "script"));
    if (target == "clash" || target == "clashr") && script_flag.is_undef() {
        expand.define(TriBool::True);
    }
    let expand_val = expand.get(false);
    let mut clash_new = clash_new_field.get(settings.clash_use_new_field);
    let mut clash_script = script_flag.get(false);
    if !expand_val {
        clash_new = true;
    } else {
        clash_script = false;
    }
    let dev_id = get_arg(args, "dev_id");
    ExtraSettings {
        authorized,
        append_proxy_type: TriBool::parse(get_arg(args, "append_type")).get(settings.append_type),
        clash_proxies_style: settings.clash_proxies_style.clone(),
        clash_proxy_groups_style: settings.clash_proxy_groups_style.clone(),
        tfo: TriBool::parse(get_arg(args, "tfo")).define(settings.tfo_flag),
        udp: TriBool::parse(get_arg(args, "udp")).define(settings.udp_flag),
        skip_cert_verify: TriBool::parse(get_arg(args, "scv")).define(settings.skip_cert_verify),
        tls13: TriBool::parse(get_arg(args, "tls13")).define(settings.tls13_flag),
        sort_flag: TriBool::parse(get_arg(args, "sort")).get(settings.enable_sort),
        filter_deprecated: TriBool::parse(get_arg(args, "fdn")).get(settings.filter_deprecated),
        clash_new_field_name: clash_new,
        clash_script,
        clash_classical_ruleset: TriBool::parse(get_arg(args, "classic")).get(false),
        nodelist: TriBool::parse(get_arg(args, "list")).get(false),
        surge_ssr_path: settings.surge_ssr_path.clone(),
        quanx_dev_id: if dev_id.is_empty() { settings.quanx_dev_id.clone() } else { dev_id.to_string() },
        enable_rule_generator: settings.enable_rule_gen,
        overwrite_original_rules: settings.overwrite_original_rules,
        managed_config_prefix: if !expand_val { settings.managed_config_prefix.clone() } else { String::new() },
        singbox_add_clash_modes: settings.singbox_add_clash_modes,
        max_allowed_rules: settings.max_allowed_rules,
        surge_resolve_hostname: settings.surge_resolve_hostname,
        ..ExtraSettings::default()
    }
}

fn check_external_base(path: &str, base_path: &str, dest: &mut String) {
    if is_link(path) || (!base_path.is_empty() && path.starts_with(base_path) && file_exist(path, true)) {
        *dest = path.to_string();
    }
}

fn apply_external_bases(
    extconf: &crate::config::ExternalConfig,
    base_path: &str,
    simple_sub: bool,
    bases: &mut BasePaths,
) {
    check_external_base(&extconf.sssub_rule_base, base_path, &mut bases.sssub);
    if simple_sub {
        return;
    }
    check_external_base(&extconf.clash_rule_base, base_path, &mut bases.clash);
    check_external_base(&extconf.surge_rule_base, base_path, &mut bases.surge);
    check_external_base(&extconf.surfboard_rule_base, base_path, &mut bases.surfboard);
    check_external_base(&extconf.mellow_rule_base, base_path, &mut bases.mellow);
    check_external_base(&extconf.quan_rule_base, base_path, &mut bases.quan);
    check_external_base(&extconf.quanx_rule_base, base_path, &mut bases.quanx);
    check_external_base(&extconf.loon_rule_base, base_path, &mut bases.loon);
    check_external_base(&extconf.singbox_rule_base, base_path, &mut bases.singbox);
}

/// Applies either an external config file/URL or inline `groups`/`ruleset` query params.
pub async fn resolve_sub_config(
    args: &[(String, String)],
    settings: &Settings,
    cache: &FetchCache,
    simple_sub: bool,
    ext: &mut ExtraSettings,
    tpl_args: &mut TemplateArgs,
) -> SubConfig {
    let mut cfg = SubConfig {
        bases: BasePaths::from_settings(settings),
        groups: settings.custom_proxy_groups.clone(),
        ruleset_cfgs: settings.custom_rulesets.clone(),
        includes: settings.include_remarks.clone(),
        excludes: settings.exclude_remarks.clone(),
        add_emoji: TriBool::parse(get_arg(args, "add_emoji")),
        remove_emoji: TriBool::parse(get_arg(args, "remove_emoji")),
    };
    let ext_cfg_url = if get_arg(args, "config").is_empty() {
        settings.default_ext_config.as_str()
    } else {
        get_arg(args, "config")
    };
    if !ext_cfg_url.is_empty() {
        load_and_apply_external(ext_cfg_url, settings, cache, simple_sub, ext, tpl_args, &mut cfg).await;
    } else if !simple_sub && !ext.nodelist {
        apply_inline_groups_and_rules(args, &mut cfg);
    }
    cfg
}

async fn load_and_apply_external(
    ext_cfg_url: &str,
    settings: &Settings,
    cache: &FetchCache,
    simple_sub: bool,
    ext: &mut ExtraSettings,
    tpl_args: &mut TemplateArgs,
    cfg: &mut SubConfig,
) {
    let cfg_proxy = parse_proxy(&settings.proxy_config);
    let opts = FetchOptions {
        proxy: &cfg_proxy,
        cache_ttl: settings.cache_config,
        scope_limit: true,
        max_size: settings.max_allowed_download_size,
        serve_cache_on_fail: settings.serve_cache_on_fetch_fail,
        request_headers: None,
        cache: Some(cache),
    };
    let raw_ext = fetch_with_headers(ext_cfg_url, &opts).await.0;
    let Ok(extconf) = load_external_config(&raw_ext, settings, tpl_args) else {
        return;
    };
    for (k, v) in &extconf.local_vars {
        tpl_args.local_vars.insert(k.clone(), v.clone());
    }
    if !ext.nodelist {
        apply_external_bases(&extconf, &settings.base_path, simple_sub, &mut cfg.bases);
        if !simple_sub {
            if !extconf.surge_ruleset.is_empty() {
                cfg.ruleset_cfgs = extconf.surge_ruleset;
            }
            if !extconf.custom_proxy_group.is_empty() {
                cfg.groups = extconf.custom_proxy_group;
            }
            ext.enable_rule_generator = extconf.enable_rule_generator;
            ext.overwrite_original_rules = extconf.overwrite_original_rules;
        }
    }
    if !extconf.rename.is_empty() {
        ext.rename_array = extconf.rename;
    }
    if !extconf.emoji.is_empty() {
        ext.emoji_array = extconf.emoji;
    }
    if !extconf.include.is_empty() {
        cfg.includes = extconf.include;
    }
    if !extconf.exclude.is_empty() {
        cfg.excludes = extconf.exclude;
    }
    cfg.add_emoji.define(extconf.add_emoji);
    cfg.remove_emoji.define(extconf.remove_old_emoji);
}

fn apply_inline_groups_and_rules(args: &[(String, String)], cfg: &mut SubConfig) {
    let raw_groups = url_safe_base64_decode(get_arg(args, "groups"));
    if !raw_groups.is_empty() {
        cfg.groups = raw_groups
            .split('@')
            .filter_map(ProxyGroupConfig::from_ini)
            .collect();
    }
    let raw_rules = url_safe_base64_decode(get_arg(args, "ruleset"));
    if !raw_rules.is_empty() {
        cfg.ruleset_cfgs = raw_rules
            .split('@')
            .filter_map(RulesetConfig::from_ini)
            .collect();
    }
}

/// Resolves active ruleset contents, refreshing when overridden or requested.
pub async fn resolve_rulesets<'a>(
    state: &SharedState,
    settings: &'a Settings,
    cache: &FetchCache,
    ruleset_cfgs: &[RulesetConfig],
    enabled: bool,
) -> std::borrow::Cow<'a, [RulesetContent]> {
    if !enabled {
        return std::borrow::Cow::Owned(Vec::new());
    }
    if ruleset_cfgs != settings.custom_rulesets.as_slice() {
        return std::borrow::Cow::Owned(
            refresh_ruleset_list(
                ruleset_cfgs,
                &settings.proxy_ruleset,
                settings.cache_ruleset,
                settings.max_allowed_download_size,
                settings.serve_cache_on_fetch_fail,
                settings.max_allowed_rulesets,
                cache,
            )
            .await,
        );
    }
    if settings.update_ruleset_on_request {
        let refreshed = refresh_ruleset_list(
            &settings.custom_rulesets,
            &settings.proxy_ruleset,
            settings.cache_ruleset,
            settings.max_allowed_download_size,
            settings.serve_cache_on_fetch_fail,
            settings.max_allowed_rulesets,
            cache,
        )
        .await;
        std::sync::Arc::make_mut(&mut state.write().await.settings).rulesets_content =
            refreshed.clone();
        return std::borrow::Cow::Owned(refreshed);
    }
    std::borrow::Cow::Borrowed(&settings.rulesets_content)
}
