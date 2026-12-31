//! Ruleset format conversion mirroring `src/generator/config/ruleconvert.cpp`.
//!
//! Converts Surge, Clash (`payload:` domain/ipcidr/classical), and Quantumult X
//! rulesets into Clash YAML rules, Surge/Surfboard/Loon/Mellow/Quan/QuanX INI
//! sections, and sing-box `route` JSON objects.
//!
//! Fixes C++ bugs:
//! - Exact rule-type token matching bounded by `,` instead of loose prefix checks.
//! - Safe `[]` inline rule stripping without out-of-bounds slicing.
//! - Strict `max_allowed_rules` enforcement across every loop (when `> 0`).
//! - `IP-CIDR6` support and `src_` -> `source_` normalization in sing-box rules.
//! - Preserving existing `route.final` instead of overwriting it with `""`.
//! - Preserving case sensitivity for regex, process, package, user, and inbound rules.
//!
//! # Example
//!
//! ```
//! use subconverter_rs::generator::ruleconvert::convert_ruleset;
//! use subconverter_rs::model::RulesetType;
//!
//! let clash = "payload:\n  - '.example.com'\n  - '1.2.3.0/24'\n";
//! let surge = convert_ruleset(clash, RulesetType::ClashDomain);
//! assert!(surge.contains("DOMAIN-SUFFIX,example.com"));
//! assert!(surge.contains("IP-CIDR,1.2.3.0/24"));
//! ```

use serde_json::{Map, Value};

use crate::generator::ruleconvert_targets::{
    append_singbox_rule, convert_clash_payload, convert_quanx_ruleset, expand_surge_entry,
    format_inline_surge_rule, is_comment_or_empty, matches_rule_type, rewrite_final_to_match,
    rule_type_token, strip_inline_comment, transform_rule_to_common, transform_rule_to_singbox,
    try_emit_remote_rule, CLASH_RULE_TYPES,
};
use crate::model::{RulesetContent, RulesetType};
use crate::utils::file::file_exist;
use crate::utils::ini_reader::{IniReader, NONAME_KEY};
use crate::utils::network::is_link;

/// Converts a raw ruleset body from Clash YAML or QuanX syntax into Surge syntax.
///
/// Surge rulesets are returned unchanged. Clash `payload:` lists are detected
/// via a linear line scan and converted according to `rule_type`.
pub fn convert_ruleset(content: &str, rule_type: RulesetType) -> String {
    if rule_type == RulesetType::Surge {
        return content.to_string();
    }
    let has_clash_payload = content
        .split('\n')
        .any(|line| line.trim_end_matches('\r').trim() == "payload:");
    if has_clash_payload {
        convert_clash_payload(content, rule_type)
    } else {
        convert_quanx_ruleset(content)
    }
}

/// Renders converted rulesets as a Clash YAML `rules:` (or legacy `Rule:`) block.
///
/// When `max_allowed_rules > 0`, at most that many converted rules are appended.
pub fn ruleset_to_clash_str(
    ruleset_content: &[RulesetContent],
    overwrite_original_rules: bool,
    new_field_name: bool,
    existing_rules: &[String],
    max_allowed_rules: usize,
) -> String {
    let field_name = if new_field_name { "rules" } else { "Rule" };
    let mut out = String::with_capacity(existing_rules.len().saturating_mul(40) + 64);
    out.push_str(field_name);
    out.push_str(":\n");

    if !overwrite_original_rules {
        for rule in existing_rules {
            push_yaml_rule(&mut out, rule);
        }
    }

    let mut total_rules = 0usize;
    for entry in ruleset_content {
        if limit_reached(total_rules, max_allowed_rules) {
            break;
        }
        if entry.rule_content.is_empty() {
            continue;
        }
        if let Some(inline) = entry.rule_content.strip_prefix("[]") {
            let trimmed = inline.trim();
            if trimmed.is_empty() {
                continue;
            }
            let rewritten = rewrite_final_to_match(trimmed);
            push_yaml_rule(&mut out, &transform_rule_to_common(&rewritten, &entry.rule_group, false));
            total_rules += 1;
            continue;
        }
        let converted = convert_ruleset(&entry.rule_content, entry.rule_type);
        for raw_line in converted.split('\n') {
            if limit_reached(total_rules, max_allowed_rules) {
                break;
            }
            let line = raw_line.trim();
            if is_comment_or_empty(line) || !matches_rule_type(line, CLASH_RULE_TYPES) {
                continue;
            }
            let clean = strip_inline_comment(line);
            push_yaml_rule(&mut out, &transform_rule_to_common(clean, &entry.rule_group, false));
            total_rules += 1;
        }
    }
    out
}

/// Populates the target rule section in `ini` for Surge, Surfboard, Loon, Mellow, Quan, or QuanX.
///
/// Target mapping for `surge_ver`:
/// - `0`: Mellow (`[RoutingRule]`)
/// - `-1`: Quantumult X (`[filter_local]` and `[filter_remote]`)
/// - `-2`: Quantumult (`[TCP]`)
/// - `-3`: Surfboard (`[Rule]`)
/// - `-4`: Loon (`[Rule]` and `[Remote Rule]`)
/// - `>= 2` (default): Surge (`[Rule]`)
pub fn ruleset_to_surge(
    ini: &mut IniReader,
    ruleset_content: &[RulesetContent],
    surge_ver: i32,
    overwrite_original_rules: bool,
    remote_path_prefix: &str,
    max_allowed_rules: usize,
) {
    let section = match surge_ver {
        0 => "RoutingRule",
        -1 => "filter_local",
        -2 => "TCP",
        _ => "Rule",
    };
    if overwrite_original_rules {
        ini.clear_section(section);
        match surge_ver {
            -1 => ini.clear_section("filter_remote"),
            -4 => ini.clear_section("Remote Rule"),
            _ => {}
        }
    }

    let mut total_rules = 0usize;
    let mut all_rules = Vec::new();
    for entry in ruleset_content {
        if limit_reached(total_rules, max_allowed_rules) {
            break;
        }
        if entry.rule_path.is_empty() {
            if let Some(rule) = format_inline_surge_rule(entry, surge_ver) {
                all_rules.push(rule);
                total_rules += 1;
            }
            continue;
        }
        if try_emit_remote_rule(ini, entry, surge_ver, remote_path_prefix, &mut all_rules) {
            continue;
        }
        if entry.rule_content.is_empty()
            || (!file_exist(&entry.rule_path, true) && !is_link(&entry.rule_path))
        {
            continue;
        }
        expand_surge_entry(entry, surge_ver, max_allowed_rules, &mut total_rules, &mut all_rules);
    }

    for rule in all_rules {
        ini.set(section, NONAME_KEY, &rule);
    }
}

/// Appends converted route rules into `base_rule["route"]` for sing-box.
///
/// Preserves any existing `route.final` when no inline `[]FINAL`/`[]MATCH` entry
/// supplies a new default outbound.
pub fn ruleset_to_singbox(
    base_rule: &mut Value,
    ruleset_content: &[RulesetContent],
    overwrite_original_rules: bool,
    add_clash_modes: bool,
    max_allowed_rules: usize,
) {
    let mut rules = if !overwrite_original_rules {
        base_rule
            .get("route")
            .and_then(|r| r.get("rules"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    rules.push(serde_json::json!({"protocol": "dns", "outbound": "dns-out"}));
    if add_clash_modes {
        rules.push(serde_json::json!({"clash_mode": "Global", "outbound": "GLOBAL"}));
        rules.push(serde_json::json!({"clash_mode": "Direct", "outbound": "DIRECT"}));
    }

    let mut total_rules = 0usize;
    let mut final_outbound = String::new();
    for entry in ruleset_content {
        if limit_reached(total_rules, max_allowed_rules) {
            break;
        }
        if entry.rule_content.is_empty() {
            continue;
        }
        if let Some(inline) = entry.rule_content.strip_prefix("[]") {
            let trimmed = inline.trim();
            if trimmed.is_empty() {
                continue;
            }
            let head = rule_type_token(trimmed);
            if head == "FINAL" || head == "MATCH" {
                final_outbound = entry.rule_group.clone();
                continue;
            }
            if let Some(obj) = transform_rule_to_singbox(trimmed, &entry.rule_group) {
                rules.push(obj);
                total_rules += 1;
            }
            continue;
        }
        let converted = convert_ruleset(&entry.rule_content, entry.rule_type);
        let mut grouped = Map::new();
        for raw_line in converted.split('\n') {
            if limit_reached(total_rules, max_allowed_rules) {
                break;
            }
            let line = raw_line.trim();
            if !is_comment_or_empty(line)
                && append_singbox_rule(&mut grouped, strip_inline_comment(line))
            {
                total_rules += 1;
            }
        }
        if !grouped.is_empty() {
            grouped.insert("outbound".to_string(), Value::String(entry.rule_group.clone()));
            rules.push(Value::Object(grouped));
        }
    }

    if !base_rule.is_object() {
        *base_rule = Value::Object(Map::new());
    }
    let root = base_rule.as_object_mut().expect("object ensured above");
    let route = root
        .entry("route".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !route.is_object() {
        *route = Value::Object(Map::new());
    }
    let route_obj = route.as_object_mut().expect("route object ensured above");
    route_obj.insert("rules".to_string(), Value::Array(rules));
    if !final_outbound.is_empty() {
        route_obj.insert("final".to_string(), Value::String(final_outbound));
    }
}

fn limit_reached(total_rules: usize, max_allowed_rules: usize) -> bool {
    max_allowed_rules > 0 && total_rules >= max_allowed_rules
}

fn push_yaml_rule(out: &mut String, rule: &str) {
    out.push_str("  - ");
    out.push_str(rule);
    out.push('\n');
}
