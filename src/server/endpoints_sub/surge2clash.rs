//! Surge-to-Clash conversion endpoint (`/surge2clash`).
//!
//! Fixes C++ `surgeConfToClash()` bugs: missing comma before `strArray[2]` on
//! `RULE-SET` expansion and checking stale `strLine` instead of current rule line.

use std::collections::HashMap;

use axum::http::{HeaderMap, StatusCode};

use crate::generator::clash::proxy_to_clash;
use crate::generator::templates::render_template;
use crate::generator::{ExtraSettings, ParseSettings, TemplateArgs};
use crate::model::{Proxy, ProxyGroupConfig, ProxyGroupType};
use crate::server::endpoints_misc::{has_rule_type, CLASH_RULE_TYPES};
use crate::server::endpoints_sub::add_nodes::{add_nodes, NodeFetchEnv};
use crate::server::endpoints_sub::ua_and_params::{extract_request_headers, get_arg};
use crate::server::endpoints_sub::SubOutput;
use crate::server::webget::{fetch_with_headers, parse_proxy, FetchOptions};
use crate::server::SharedState;
use crate::utils::ini_reader::{IniReader, NONAME_KEY};
use crate::utils::regexp::reg_replace;

fn parse_surge_groups(ini: &IniReader) -> (Vec<ProxyGroupConfig>, Vec<String>) {
    let mut groups = Vec::new();
    let mut links = Vec::new();
    for (name, content) in ini.get_items("Proxy Group") {
        let parts: Vec<&str> = content.split(',').collect();
        let Some(first) = parts.first() else {
            continue;
        };
        let kind = first.trim();
        if !matches!(kind, "select" | "url-test" | "fallback" | "load-balance") {
            continue;
        }
        let mut cfg = ProxyGroupConfig {
            name,
            group_type: ProxyGroupType::parse(kind),
            ..ProxyGroupConfig::default()
        };
        for item in &parts[1..] {
            let trimmed = item.trim();
            if let Some(val) = trimmed.strip_prefix("url=") {
                cfg.url = val.trim().to_string();
            } else if let Some(val) = trimmed.strip_prefix("interval=") {
                cfg.interval = val.trim().parse().unwrap_or(0);
            } else if let Some(val) = trimmed.strip_prefix("policy-path=") {
                links.push(val.trim().to_string());
            } else if !trimmed.is_empty() {
                cfg.proxies.push(format!("[]{trimmed}"));
            }
        }
        groups.push(cfg);
    }
    (groups, links)
}

fn parse_surge_builtin_aliases(ini: &IniReader, groups: &mut Vec<ProxyGroupConfig>) {
    for (name, content) in ini.get_items("Proxy") {
        let kind = content.split(',').next().unwrap_or("").trim();
        let target = match kind {
            "direct" => "DIRECT",
            "reject" | "reject-tinygif" => "REJECT",
            _ => continue,
        };
        groups.push(ProxyGroupConfig {
            name,
            group_type: ProxyGroupType::Select,
            proxies: vec![format!("[]{target}")],
            ..ProxyGroupConfig::default()
        });
    }
}

fn reorder_no_resolve(rule: &str) -> String {
    if rule.matches(',').count() >= 3 {
        reg_replace(rule, "^(.*?,.*?)(,.*)(,.*)$", "$1$3$2", false, false)
    } else {
        rule.to_string()
    }
}

async fn convert_surge_rules(ini: &IniReader, opts: &FetchOptions<'_>) -> Vec<String> {
    let mut rules = Vec::new();
    for raw in ini.get_all("Rule", NONAME_KEY) {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('#')
            || line.starts_with("//")
        {
            continue;
        }
        if line.starts_with("RULE-SET,") {
            let parts: Vec<&str> = line.split(',').collect();
            if parts.len() != 3 {
                continue;
            }
            let content = fetch_with_headers(parts[1].trim(), opts).await.0;
            expand_surge_ruleset(&content, parts[2].trim(), &mut rules);
            continue;
        }
        // Fix C++ stale `strLine` bug by checking `line` directly.
        if has_rule_type(line, CLASH_RULE_TYPES) {
            rules.push(line.to_string());
        }
    }
    rules
}

fn expand_surge_ruleset(content: &str, group: &str, out: &mut Vec<String>) {
    for sub_raw in content.lines() {
        let sub = sub_raw.trim_end_matches('\r').trim();
        if sub.is_empty()
            || sub.starts_with(';')
            || sub.starts_with('#')
            || sub.starts_with("//")
            || !has_rule_type(sub, CLASH_RULE_TYPES)
        {
            continue;
        }
        // Fix C++ missing comma before strArray[2].
        let joined = format!("{sub},{group}");
        out.push(reorder_no_resolve(&joined));
    }
}

fn yaml_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn append_rules_yaml(base_yaml: &str, rule_key: &str, rules: &[String]) -> String {
    let mut out = String::with_capacity(base_yaml.len() + rules.len() * 40 + 32);
    let empty_inline = format!("{rule_key}: []");
    let empty_line = format!("{rule_key}:");
    let mut replaced = false;
    for line in base_yaml.lines() {
        let trimmed = line.trim();
        if !replaced && (trimmed == empty_inline || trimmed == empty_line) {
            write_rules_block(&mut out, rule_key, rules);
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        if !out.ends_with('\n') && !out.is_empty() {
            out.push('\n');
        }
        write_rules_block(&mut out, rule_key, rules);
    }
    out
}

fn write_rules_block(out: &mut String, rule_key: &str, rules: &[String]) {
    out.push_str(rule_key);
    out.push_str(":\n");
    for r in rules {
        out.push_str("  - ");
        out.push_str(&yaml_quote(r));
        out.push('\n');
    }
}

/// Converts a remote/local Surge configuration URL into Clash YAML.
pub async fn surge2clash_inner(
    state: SharedState,
    args: &[(String, String)],
    req_headers: &HeaderMap,
) -> SubOutput {
    let (settings, cache) = {
        let guard = state.read().await;
        (guard.settings.clone(), guard.cache.clone())
    };
    let raw_link = get_arg(args, "link");
    let url = if raw_link.is_empty() { settings.default_urls.as_str() } else { raw_link };
    if url.is_empty() {
        return SubOutput::text(StatusCode::BAD_REQUEST, "Invalid request!");
    }
    if url == "link" {
        return SubOutput::text(
            StatusCode::BAD_REQUEST,
            "Please insert your subscription link instead of clicking the default link.",
        );
    }
    let proxy_cfg = parse_proxy(&settings.proxy_config);
    let cfg_opts = FetchOptions {
        proxy: &proxy_cfg,
        cache_ttl: settings.cache_config,
        scope_limit: true,
        max_size: settings.max_allowed_download_size,
        serve_cache_on_fail: settings.serve_cache_on_fetch_fail,
        request_headers: None,
        cache: Some(&cache),
    };
    let mut tpl_args = TemplateArgs {
        global_vars: settings.template_vars.clone(),
        ..TemplateArgs::default()
    };
    tpl_args.local_vars.insert(
        "clash.new_field_name".to_string(),
        if settings.clash_use_new_field { "true" } else { "false" }.to_string(),
    );
    tpl_args.request_params.insert("target".to_string(), "clash".to_string());
    tpl_args.request_params.insert("url".to_string(), url.to_string());

    let raw_base = fetch_with_headers(&settings.clash_base, &cfg_opts).await.0;
    let rendered_base = match render_template(&raw_base, &tpl_args, &settings.template_path) {
        Ok(b) => b,
        Err(e) => return SubOutput::text(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let surge_body = fetch_with_headers(url, &cfg_opts).await.0;
    let mut ini = IniReader::new();
    ini.store_any_line = true;
    ini.add_direct_save_section("Rule");
    if let Err(err) = ini.parse(&surge_body) {
        return SubOutput::text(StatusCode::BAD_REQUEST, format!("Parsing Surge config failed! Reason: {err}"));
    }
    if !ini.section_exist("Proxy") || !ini.section_exist("Proxy Group") || !ini.section_exist("Rule") {
        return SubOutput::text(StatusCode::BAD_REQUEST, "Incomplete surge config! Missing critical sections!");
    }
    let (mut groups, mut links) = parse_surge_groups(&ini);
    links.insert(0, url.to_string());
    let mut nodes: Vec<Proxy> = Vec::new();
    let mut parse_set = ParseSettings {
        proxy: parse_proxy(&settings.proxy_subscription),
        authorized: !settings.api_mode,
        request_headers: extract_request_headers(req_headers),
        ..ParseSettings::default()
    };
    let env = NodeFetchEnv {
        cache_subscription: settings.cache_subscription,
        max_download_size: settings.max_allowed_download_size,
        serve_cache_on_fail: settings.serve_cache_on_fetch_fail,
        cache: cache.clone(),
    };
    for link in &links {
        if !add_nodes(link, &mut nodes, 0, &mut parse_set, &env).await
            && !settings.skip_failed_links
        {
            return SubOutput::text(
                StatusCode::BAD_REQUEST,
                format!("The following link doesn't contain any valid node info: {link}"),
            );
        }
    }
    if nodes.is_empty() {
        return SubOutput::text(StatusCode::BAD_REQUEST, "No nodes were found!");
    }
    parse_surge_builtin_aliases(&ini, &mut groups);
    let ext = ExtraSettings {
        sort_flag: settings.enable_sort,
        filter_deprecated: settings.filter_deprecated,
        clash_new_field_name: settings.clash_use_new_field,
        udp: settings.udp_flag,
        tfo: settings.tfo_flag,
        skip_cert_verify: settings.skip_cert_verify,
        tls13: settings.tls13_flag,
        clash_proxies_style: settings.clash_proxies_style.clone(),
        clash_proxy_groups_style: settings.clash_proxy_groups_style.clone(),
        enable_rule_generator: false,
        ..ExtraSettings::default()
    };
    let clash_yaml = proxy_to_clash(&mut nodes, &rendered_base, &[], &groups, false, &ext);
    let rule_proxy = parse_proxy(&settings.proxy_ruleset);
    let rule_opts = FetchOptions {
        proxy: &rule_proxy,
        cache_ttl: settings.cache_ruleset,
        scope_limit: true,
        max_size: settings.max_allowed_download_size,
        serve_cache_on_fail: settings.serve_cache_on_fetch_fail,
        request_headers: None,
        cache: Some(&cache),
    };
    let rules = convert_surge_rules(&ini, &rule_opts).await;
    let rule_key = if settings.clash_use_new_field { "rules" } else { "Rule" };
    let mut headers = HashMap::new();
    headers.insert("profile-update-interval".to_string(), (settings.update_interval / 3600).to_string());
    SubOutput {
        status: StatusCode::OK,
        headers,
        body: append_rules_yaml(&clash_yaml, rule_key, &rules),
    }
}
