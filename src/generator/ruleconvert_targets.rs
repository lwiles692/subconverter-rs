//! Target-specific rule type tables, normalization, and formatting helpers for `ruleconvert`.
//!
//! Fixes legacy C++ `startsWith` prefix collisions (e.g., `DOMAIN-FAKE` matching `DOMAIN`),
//! adds `IP-CIDR6` to [`SINGBOX_RULE_TYPES`], normalizes `src_` to `source_` in sing-box
//! rule aggregation, and preserves case sensitivity for regex and process matchers.

mod formats;

pub(crate) use formats::{
    convert_clash_payload, convert_quanx_ruleset, expand_surge_entry, format_inline_surge_rule,
    try_emit_remote_rule,
};

use serde_json::{Map, Value};

/// Rule types supported across all rule-based proxy clients.
pub const BASIC_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "SRC-IP-CIDR",
    "GEOIP",
    "MATCH",
    "FINAL",
];

/// Rule types accepted by Clash / ClashR / Mihomo.
pub const CLASH_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "SRC-IP-CIDR",
    "GEOIP",
    "MATCH",
    "FINAL",
    "IP-CIDR6",
    "SRC-PORT",
    "DST-PORT",
    "PROCESS-NAME",
];

/// Rule types accepted by Surge v2 and Mellow.
pub const SURGE2_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "SRC-IP-CIDR",
    "GEOIP",
    "MATCH",
    "FINAL",
    "IP-CIDR6",
    "USER-AGENT",
    "URL-REGEX",
    "PROCESS-NAME",
    "IN-PORT",
    "DEST-PORT",
    "SRC-IP",
];

/// Rule types accepted by Surge v3+ and Loon.
pub const SURGE_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "SRC-IP-CIDR",
    "GEOIP",
    "MATCH",
    "FINAL",
    "IP-CIDR6",
    "USER-AGENT",
    "URL-REGEX",
    "AND",
    "OR",
    "NOT",
    "PROCESS-NAME",
    "IN-PORT",
    "DEST-PORT",
    "SRC-IP",
];

/// Rule types accepted by Quantumult and Quantumult X.
pub const QUANX_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "SRC-IP-CIDR",
    "GEOIP",
    "MATCH",
    "FINAL",
    "USER-AGENT",
    "HOST",
    "HOST-SUFFIX",
    "HOST-KEYWORD",
];

/// Rule types accepted by Surfboard.
pub const SURF_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "SRC-IP-CIDR",
    "GEOIP",
    "MATCH",
    "FINAL",
    "IP-CIDR6",
    "PROCESS-NAME",
    "IN-PORT",
    "DEST-PORT",
    "SRC-IP",
];

/// Rule types accepted by sing-box route rules (including `IP-CIDR6`).
pub const SINGBOX_RULE_TYPES: &[&str] = &[
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "SRC-IP-CIDR",
    "GEOIP",
    "MATCH",
    "FINAL",
    "IP-VERSION",
    "INBOUND",
    "PROTOCOL",
    "NETWORK",
    "GEOSITE",
    "SRC-GEOIP",
    "DOMAIN-REGEX",
    "PROCESS-NAME",
    "PROCESS-PATH",
    "PACKAGE-NAME",
    "PORT",
    "PORT-RANGE",
    "SRC-PORT",
    "SRC-PORT-RANGE",
    "USER",
    "USER-ID",
];

/// Returns the rule-type token before the first comma, or the whole line if none exists.
pub(crate) fn rule_type_token(line: &str) -> &str {
    match line.split_once(',') {
        Some((head, _)) => head,
        None => line,
    }
}

/// Checks whether `line`'s exact rule-type token (bounded by `,` or end-of-line) is in `allowed`.
pub(crate) fn matches_rule_type(line: &str, allowed: &[&str]) -> bool {
    allowed.contains(&rule_type_token(line))
}

/// Returns `true` for blank lines or comment lines (`;`, `#`, `//`).
pub(crate) fn is_comment_or_empty(line: &str) -> bool {
    line.is_empty() || line.starts_with(';') || line.starts_with('#') || line.starts_with("//")
}

/// Strips an inline `//` comment and trailing whitespace from a rule line.
pub(crate) fn strip_inline_comment(line: &str) -> &str {
    match line.find("//") {
        Some(idx) => line[..idx].trim(),
        None => line,
    }
}

/// Rewrites a Surge/Clash/QuanX rule line to include `group` as its target policy.
pub(crate) fn transform_rule_to_common(input: &str, group: &str, no_resolve_only: bool) -> String {
    let mut parts = input.split(',');
    let first = parts.next().unwrap_or("");
    let Some(second) = parts.next() else {
        return format!("{first},{group}");
    };
    let mut out = String::with_capacity(input.len() + group.len() + 2);
    out.push_str(first);
    out.push(',');
    out.push_str(second);
    out.push(',');
    out.push_str(group);
    if let Some(third) = parts.next() {
        if !no_resolve_only || third.trim() == "no-resolve" {
            out.push(',');
            out.push_str(third);
        }
    }
    out
}

/// Replaces a leading `FINAL` rule type token with `MATCH` (boundary-aware).
pub(crate) fn rewrite_final_to_match(line: &str) -> String {
    if line == "FINAL" {
        "MATCH".to_string()
    } else if let Some(rest) = line.strip_prefix("FINAL,") {
        format!("MATCH,{rest}")
    } else {
        line.to_string()
    }
}

/// Replaces a leading `MATCH` rule type token with `FINAL` (boundary-aware).
pub(crate) fn rewrite_match_to_final(line: &str) -> String {
    if line == "MATCH" {
        "FINAL".to_string()
    } else if let Some(rest) = line.strip_prefix("MATCH,") {
        format!("FINAL,{rest}")
    } else {
        line.to_string()
    }
}

/// Converts a single inline rule line into a sing-box route rule object.
pub(crate) fn transform_rule_to_singbox(rule: &str, group: &str) -> Option<Value> {
    let mut parts = rule.split(',');
    let raw_type = parts.next()?.trim();
    let raw_value = parts.next()?.trim();
    if raw_type.is_empty() {
        return None;
    }
    let key = normalize_singbox_key(raw_type);
    let mut map = Map::new();
    if key == "match" || key == "final" {
        map.insert("outbound".to_string(), Value::String(raw_value.to_string()));
        return Some(Value::Object(map));
    }
    let value = normalize_singbox_value(&key, raw_value);
    map.insert(key, Value::String(value));
    map.insert("outbound".to_string(), Value::String(group.to_string()));
    Some(Value::Object(map))
}

/// Appends one rule line into an aggregated sing-box route rule map.
///
/// Returns `true` if a supported rule entry was appended.
pub(crate) fn append_singbox_rule(rule_map: &mut Map<String, Value>, line: &str) -> bool {
    let mut parts = line.split(',');
    let Some(raw_type) = parts.next().map(str::trim) else {
        return false;
    };
    let Some(raw_value) = parts.next().map(str::trim) else {
        return false;
    };
    if !SINGBOX_RULE_TYPES.contains(&raw_type) {
        return false;
    }
    let key = normalize_singbox_key(raw_type);
    let value = normalize_singbox_value(&key, raw_value);
    let is_int_key = matches!(key.as_str(), "port" | "source_port" | "ip_version" | "user_id");
    let entry = rule_map
        .entry(key)
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(arr) = entry {
        if is_int_key {
            if let Ok(num) = value.parse::<u64>() {
                arr.push(Value::Number(num.into()));
                return true;
            }
        }
        arr.push(Value::String(value));
        return true;
    }
    false
}

fn normalize_singbox_key(raw_type: &str) -> String {
    raw_type
        .to_ascii_lowercase()
        .replace('-', "_")
        .replace("ip_cidr6", "ip_cidr")
        .replace("src_", "source_")
}

fn normalize_singbox_value(key: &str, raw_value: &str) -> String {
    match key {
        "domain_regex" | "process_name" | "process_path" | "package_name" | "user" | "inbound" => {
            raw_value.to_string()
        }
        _ => raw_value.to_ascii_lowercase(),
    }
}
