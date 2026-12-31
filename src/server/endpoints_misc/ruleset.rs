//! Ruleset formatting and `/getruleset` handler.

use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use crate::generator::ruleconvert::convert_ruleset;
use crate::model::RulesetConfig;
use crate::server::endpoints_sub::ua_and_params::{get_arg, query_pairs};
use crate::server::webget::refresh_ruleset_list;
use crate::server::SharedState;
use crate::utils::base64::url_safe_base64_decode;
use crate::utils::regexp::reg_replace;
use crate::utils::string::to_i32;

/// Clash-supported rule type prefixes.
pub(crate) const CLASH_RULE_TYPES: &[&str] = &[
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "SRC-IP-CIDR", "GEOIP", "MATCH",
    "FINAL", "IP-CIDR6", "SRC-PORT", "DST-PORT", "PROCESS-NAME",
];

const SURGE_RULE_TYPES: &[&str] = &[
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "SRC-IP-CIDR", "GEOIP", "MATCH",
    "FINAL", "IP-CIDR6", "USER-AGENT", "URL-REGEX", "AND", "OR", "NOT", "PROCESS-NAME",
    "IN-PORT", "DEST-PORT", "SRC-IP",
];

const QUANX_RULE_TYPES: &[&str] = &[
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "SRC-IP-CIDR", "GEOIP", "MATCH",
    "FINAL", "USER-AGENT", "HOST", "HOST-SUFFIX", "HOST-KEYWORD",
];

/// Checks exact rule type token matching (before the first comma).
pub(crate) fn has_rule_type(line: &str, allowed: &[&str]) -> bool {
    let head = line.split(',').next().unwrap_or("");
    allowed.contains(&head)
}

fn format_quanx_line(line: &str, group: &str) -> Option<String> {
    if !has_rule_type(line, QUANX_RULE_TYPES) && !line.starts_with("IP-CIDR6,") {
        return None;
    }
    let mut formatted = if let Some(rest) = line.strip_prefix("IP-CIDR6") {
        format!("IP6-CIDR{rest},{group}")
    } else {
        format!("{line},{group}")
    };
    if formatted.matches(',').count() >= 3 {
        let re = "^(.*?,.*?)(,.*)(,.*)$";
        let mid = reg_replace(&formatted, re, "$2", false, false);
        formatted = if mid == ",no-resolve" {
            reg_replace(&formatted, re, "$1$3$2", false, false)
        } else {
            reg_replace(&formatted, re, "$1$3", false, false)
        };
    }
    Some(formatted)
}

fn format_single_line(line: &str, type_int: i32, group: &str) -> Option<String> {
    match type_int {
        1 => has_rule_type(line, SURGE_RULE_TYPES).then(|| format!("{line}\n")),
        2 => format_quanx_line(line, group).map(|s| format!("{s}\n")),
        3 => {
            let (prefix, rest) = line
                .strip_prefix("DOMAIN-SUFFIX,")
                .map(|r| ("+.", r))
                .or_else(|| line.strip_prefix("DOMAIN,").map(|r| ("", r)))?;
            let target = rest.split(',').next().unwrap_or("").trim();
            Some(format!("  - '{prefix}{target}'\n"))
        }
        4 => {
            let rest = line
                .strip_prefix("IP-CIDR,")
                .or_else(|| line.strip_prefix("IP-CIDR6,"))?;
            let cidr = rest.split(',').next().unwrap_or("").trim();
            Some(format!("  - '{cidr}'\n"))
        }
        5 => {
            let (prefix, rest) = line
                .strip_prefix("DOMAIN-SUFFIX,")
                .map(|r| (".", r))
                .or_else(|| line.strip_prefix("DOMAIN,").map(|r| ("", r)))?;
            let target = rest.split(',').next().unwrap_or("").trim();
            Some(format!("{prefix}{target}\n"))
        }
        6 => has_rule_type(line, CLASH_RULE_TYPES).then(|| format!("  - {line}\n")),
        _ => None,
    }
}

fn format_ruleset_lines(raw: &str, type_int: i32, group: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 64);
    if matches!(type_int, 3 | 4 | 6) {
        out.push_str("payload:\n");
    }
    for raw_line in raw.lines() {
        let mut line = raw_line.trim_end_matches('\r');
        if let Some(pos) = line.find("//") {
            line = line[..pos].trim();
        }
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(formatted) = format_single_line(line, type_int, group) {
            out.push_str(&formatted);
        }
    }
    if out == "payload:\n" {
        match type_int {
            3 => out.push_str("  - '--placeholder--'"),
            4 => out.push_str("  - '0.0.0.0/32'"),
            6 => out.push_str("  - 'DOMAIN,--placeholder--'"),
            _ => {}
        }
    }
    out
}

fn utf8_resp(status: StatusCode, body: impl Into<String>) -> Response {
    let mut resp = (status, body.into()).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain;charset=utf-8"),
    );
    resp
}

/// `GET /getruleset` handler (`type=1..6`, Base64 URL-safe `url` & `group`).
pub async fn getruleset(
    State(state): State<SharedState>,
    RawQuery(raw_query): RawQuery,
) -> Response {
    let args = query_pairs(raw_query.as_deref());
    let url = url_safe_base64_decode(get_arg(&args, "url"));
    let type_str = get_arg(&args, "type");
    let group = url_safe_base64_decode(get_arg(&args, "group"));
    let type_int = to_i32(type_str, 0);
    if url.is_empty()
        || type_str.is_empty()
        || (type_int == 2 && group.is_empty())
        || !(1..=6).contains(&type_int)
    {
        return utf8_resp(StatusCode::BAD_REQUEST, "Invalid request!");
    }
    let (settings, cache) = {
        let guard = state.read().await;
        (guard.settings.clone(), guard.cache.clone())
    };
    let cfgs: Vec<RulesetConfig> = url
        .split('|')
        .filter_map(|part| RulesetConfig::from_ini(&format!("ruleset,{part}")))
        .collect();
    let contents = refresh_ruleset_list(
        &cfgs,
        &settings.proxy_ruleset,
        settings.cache_ruleset,
        settings.max_allowed_download_size,
        settings.serve_cache_on_fetch_fail,
        settings.max_allowed_rulesets,
        &cache,
    )
    .await;
    let mut combined = String::new();
    for entry in contents {
        combined.push_str(&convert_ruleset(&entry.rule_content, entry.rule_type));
        if !combined.ends_with('\n') && !combined.is_empty() {
            combined.push('\n');
        }
    }
    if combined.is_empty() {
        return utf8_resp(StatusCode::BAD_REQUEST, "Invalid request!");
    }
    utf8_resp(StatusCode::OK, format_ruleset_lines(&combined, type_int, &group))
}
