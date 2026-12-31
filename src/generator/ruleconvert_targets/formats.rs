//! Ruleset payload parsing and Surge remote/expanded rule helpers for `ruleconvert`.

use crate::generator::ruleconvert::convert_ruleset;
use crate::generator::ruleconvert_targets::{
    is_comment_or_empty, matches_rule_type, rewrite_match_to_final, rule_type_token,
    strip_inline_comment, transform_rule_to_common, QUANX_RULE_TYPES, SURGE2_RULE_TYPES,
    SURGE_RULE_TYPES, SURF_RULE_TYPES,
};
use crate::model::{RulesetContent, RulesetType};
use crate::utils::base64::url_safe_base64_encode;
use crate::utils::file::file_exist;
use crate::utils::ini_reader::{IniReader, NONAME_KEY};
use crate::utils::network::{is_ipv4, is_link};

/// Extracts Clash YAML `payload:` sequence entries cleanly without backtracking regexes.
pub(crate) fn convert_clash_payload(content: &str, rule_type: RulesetType) -> String {
    let mut lines = Vec::new();
    let mut saw_payload = false;
    for raw in content.split('\n') {
        let trimmed = raw.trim_end_matches('\r').trim();
        if !saw_payload && trimmed == "payload:" {
            saw_payload = true;
            continue;
        }
        let item = if let Some(rest) = trimmed.strip_prefix('-') {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                unquote_yaml_item(rest.trim())
            } else {
                trimmed
            }
        } else {
            trimmed
        };
        if rule_type == RulesetType::ClashClassical {
            lines.push(item.to_string());
        } else {
            lines.push(classify_clash_rule(item));
        }
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

fn unquote_yaml_item(s: &str) -> &str {
    if let Some(inner) = s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        return inner;
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        return inner;
    }
    s
}

fn classify_clash_rule(raw: &str) -> String {
    let line = strip_inline_comment(raw.trim());
    if is_comment_or_empty(line) {
        return line.to_string();
    }
    if let Some((addr, _)) = line.split_once('/') {
        let prefix = if is_ipv4(addr) { "IP-CIDR" } else { "IP-CIDR6" };
        return format!("{prefix},{line}");
    }
    if let Some(mut rest) = line
        .strip_prefix("+.")
        .or_else(|| line.strip_prefix('.'))
    {
        let mut is_keyword = false;
        while let Some(stripped) = rest.strip_suffix(".*") {
            is_keyword = true;
            rest = stripped;
        }
        let kind = if is_keyword {
            "DOMAIN-KEYWORD"
        } else {
            "DOMAIN-SUFFIX"
        };
        return format!("{kind},{rest}");
    }
    format!("DOMAIN,{line}")
}

/// Normalizes Quantumult X rules (`HOST*` -> `DOMAIN*`, `IP6-CIDR` -> `IP-CIDR6`, drop policy).
pub(crate) fn convert_quanx_ruleset(content: &str) -> String {
    const STRIP_POLICY_TYPES: &[&str] = &[
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "IP-CIDR",
        "IP-CIDR6",
        "USER-AGENT",
    ];
    let mut out = String::with_capacity(content.len());
    for (idx, raw) in content.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let has_cr = raw.ends_with('\r');
        let line = raw.trim_end_matches('\r');
        let normalized = normalize_quanx_type(line);
        let rewritten = strip_quanx_policy(&normalized, STRIP_POLICY_TYPES);
        out.push_str(&rewritten);
        if has_cr {
            out.push('\r');
        }
    }
    out
}

fn normalize_quanx_type(line: &str) -> String {
    let Some((head, tail)) = line.split_once(',') else {
        return line.to_string();
    };
    let mapped = match head.to_ascii_lowercase().as_str() {
        "host" => "DOMAIN",
        "host-suffix" => "DOMAIN-SUFFIX",
        "host-keyword" => "DOMAIN-KEYWORD",
        "ip6-cidr" => "IP-CIDR6",
        _ => return line.to_string(),
    };
    format!("{mapped},{tail}")
}

fn strip_quanx_policy(line: &str, types: &[&str]) -> String {
    let parts: Vec<&str> = line.split(',').collect();
    if parts.len() < 3 {
        return line.to_string();
    }
    let upper = parts[0].to_ascii_uppercase();
    if !types.contains(&upper.as_str()) {
        return line.to_string();
    }
    let pattern = parts[1].trim();
    let keep_no_resolve = parts[2].trim() == "no-resolve"
        || parts.get(3).is_some_and(|p| p.trim() == "no-resolve");
    if keep_no_resolve {
        format!("{upper},{pattern},no-resolve")
    } else {
        format!("{upper},{pattern}")
    }
}

/// Formats an inline `[]...` rule for Surge-family INI targets.
pub(crate) fn format_inline_surge_rule(entry: &RulesetContent, surge_ver: i32) -> Option<String> {
    let raw = entry.rule_content.strip_prefix("[]")?.trim();
    if raw.is_empty() {
        return None;
    }
    let line = rewrite_match_to_final(raw);
    let formatted = if surge_ver == -1 || surge_ver == -2 {
        transform_rule_to_common(&line, &entry.rule_group, true)
    } else if matches!(rule_type_token(&line), "AND" | "OR" | "NOT") {
        line
    } else {
        transform_rule_to_common(&line, &entry.rule_group, false)
    };
    Some(formatted.replace(",,", ","))
}

/// Attempts to emit a remote `RULE-SET`/`filter_remote`/`Remote Rule` reference.
pub(crate) fn try_emit_remote_rule(
    ini: &mut IniReader,
    entry: &RulesetContent,
    surge_ver: i32,
    prefix: &str,
    all_rules: &mut Vec<String>,
) -> bool {
    let (path, group, typed) = (&entry.rule_path, &entry.rule_group, &entry.rule_path_typed);
    if surge_ver == -1 && entry.rule_type == RulesetType::QuanX && is_link(path) {
        ini.set(
            "filter_remote",
            NONAME_KEY,
            &format!("{path}, tag={group}, force-policy={group}, enabled=true"),
        );
        return true;
    }
    if file_exist(path, true) && !prefix.is_empty() {
        return emit_prefixed_remote(ini, entry, surge_ver, prefix, all_rules);
    }
    if !is_link(path) {
        return false;
    }
    if surge_ver > 2 {
        let mut line = if entry.rule_type != RulesetType::Surge {
            if prefix.is_empty() {
                return true;
            }
            format!("RULE-SET,{prefix}/getruleset?type=1&url={},{group}", url_safe_base64_encode(typed))
        } else {
            format!("RULE-SET,{path},{group}")
        };
        if entry.update_interval != 0 {
            line.push_str(&format!(",update-interval={}", entry.update_interval));
        }
        all_rules.push(line);
        return true;
    }
    if surge_ver == -1 && !prefix.is_empty() {
        let line = format!(
            "{prefix}/getruleset?type=2&url={}&group={}, tag={group}, enabled=true",
            url_safe_base64_encode(typed),
            url_safe_base64_encode(group)
        );
        ini.set("filter_remote", NONAME_KEY, &line);
        return true;
    }
    if surge_ver == -4 {
        ini.set("Remote Rule", NONAME_KEY, &format!("{path},{group}"));
        return true;
    }
    false
}

fn emit_prefixed_remote(
    ini: &mut IniReader,
    entry: &RulesetContent,
    surge_ver: i32,
    prefix: &str,
    all_rules: &mut Vec<String>,
) -> bool {
    let encoded_url = url_safe_base64_encode(&entry.rule_path_typed);
    let group = &entry.rule_group;
    match surge_ver {
        v if v > 2 => {
            let mut line = format!("RULE-SET,{prefix}/getruleset?type=1&url={encoded_url},{group}");
            if entry.update_interval != 0 {
                line.push_str(&format!(",update-interval={}", entry.update_interval));
            }
            all_rules.push(line);
            true
        }
        -1 => {
            let enc_group = url_safe_base64_encode(group);
            let line = format!(
                "{prefix}/getruleset?type=2&url={encoded_url}&group={enc_group}, tag={group}, enabled=true"
            );
            ini.set("filter_remote", NONAME_KEY, &line);
            true
        }
        -4 => {
            let line = format!("{prefix}/getruleset?type=1&url={encoded_url},{group}");
            ini.set("Remote Rule", NONAME_KEY, &line);
            true
        }
        _ => false,
    }
}

/// Expands a ruleset body into individual Surge-family rule lines respecting `max_allowed_rules`.
pub(crate) fn expand_surge_entry(
    entry: &RulesetContent,
    surge_ver: i32,
    max_allowed_rules: usize,
    total_rules: &mut usize,
    all_rules: &mut Vec<String>,
) {
    let allowed = match surge_ver {
        -1 | -2 => QUANX_RULE_TYPES,
        -3 => SURF_RULE_TYPES,
        v if v > 2 => SURGE_RULE_TYPES,
        _ => SURGE2_RULE_TYPES,
    };
    let converted = convert_ruleset(&entry.rule_content, entry.rule_type);
    for raw_line in converted.split('\n') {
        if max_allowed_rules > 0 && *total_rules >= max_allowed_rules {
            break;
        }
        let line = raw_line.trim();
        if is_comment_or_empty(line) {
            continue;
        }
        let head = rule_type_token(line);
        if (surge_ver == -2 && head == "IP-CIDR6") || !matches_rule_type(line, allowed) {
            continue;
        }
        let clean = strip_inline_comment(line);
        let formatted = if surge_ver == -1 || surge_ver == -2 {
            let rewritten = clean
                .strip_prefix("IP-CIDR6,")
                .map_or_else(|| clean.to_string(), |rest| format!("IP6-CIDR,{rest}"));
            transform_rule_to_common(&rewritten, &entry.rule_group, true)
        } else if matches!(head, "AND" | "OR" | "NOT") {
            clean.to_string()
        } else {
            transform_rule_to_common(clean, &entry.rule_group, false)
        };
        all_rules.push(formatted);
        *total_rules += 1;
    }
}
