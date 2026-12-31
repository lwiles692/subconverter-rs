//! Clash Python script mode and `rule-providers` generator mirroring `renderClashScript()`.
//!
//! Fixes C++ bugs in `src/generator/template/templates.cpp`:
//! - `find_file_name()` no longer chops character 0 when a path has no separator or
//!   underflows on empty/dot filenames.
//! - Inline `[]` rules are stripped with `strip_prefix("[]")` instead of unchecked `substr(2)`.
//! - All string values interpolated into generated Python code are properly escaped.
//! - `url` prefixes are stripped safely with `strip_prefix('*')`.
//!
//! # Example
//!
//! ```
//! use subconverter_rs::generator::clash_script::render_clash_script;
//! use subconverter_rs::model::{RulesetContent, RulesetType};
//!
//! let rulesets = vec![RulesetContent {
//!     rule_group: "DIRECT".into(),
//!     rule_path: String::new(),
//!     rule_path_typed: String::new(),
//!     rule_type: RulesetType::Surge,
//!     rule_content: "[]FINAL".into(),
//!     update_interval: 0,
//! }];
//! let py = render_clash_script(&rulesets, "", "script");
//! assert!(py.contains("def main(ctx, md):"));
//! assert!(py.contains("return \"DIRECT\""));
//! ```

mod emit;

pub(crate) use emit::emit_providers_section;

use std::collections::HashSet;
use std::fmt::Write;

use crate::generator::ruleconvert::convert_ruleset;
use crate::generator::ruleconvert_targets::{
    is_comment_or_empty, rewrite_final_to_match, rule_type_token,
};
use crate::model::{RulesetContent, RulesetType};
use crate::utils::file::file_exist;
use crate::utils::network::is_link;
use crate::utils::urlencode::url_decode;

/// Generated Clash `rule-providers` entries plus either `rules` or Python `script.code`.
#[derive(Debug, Clone, Default)]
pub(crate) struct ClashProvidersOutput {
    pub providers: Vec<(String, ClashProviderEntry)>,
    pub rules: Vec<String>,
    pub script_code: Option<String>,
}

/// Single entry under Clash `rule-providers`.
#[derive(Debug, Clone)]
pub(crate) struct ClashProviderEntry {
    pub behavior: &'static str,
    pub url: String,
    pub path: String,
    pub interval: i32,
}

#[derive(Default)]
struct GroupMeta {
    name: String,
    group: String,
    url: String,
    rule_type: RulesetType,
    interval: i32,
    has_domain: bool,
    has_ipcidr: bool,
    keywords: Vec<String>,
}

/// Renders a Clash Python routing script (`def main(ctx, md): ...`) safely.
///
/// Pass `mode = "classical"` to treat non-Clash rulesets as classical providers.
pub fn render_clash_script(
    ruleset_content: &[RulesetContent],
    remote_path_prefix: &str,
    mode: &str,
) -> String {
    let classical = mode.eq_ignore_ascii_case("classical");
    let out = build_clash_providers(ruleset_content, remote_path_prefix, true, true, classical, &[]);
    out.script_code.unwrap_or_default()
}

/// Builds Clash `rule-providers` and either `rules` or Python `script.code`.
pub(crate) fn build_clash_providers(
    ruleset_content: &[RulesetContent],
    remote_path_prefix: &str,
    script: bool,
    overwrite_original_rules: bool,
    clash_classical_ruleset: bool,
    existing_rules: &[String],
) -> ClashProvidersOutput {
    let mut rules = if !overwrite_original_rules {
        existing_rules.to_vec()
    } else {
        Vec::new()
    };
    let mut seen_names = HashSet::new();
    let mut groups: Vec<GroupMeta> = Vec::new();
    let mut geoips: Vec<(String, String)> = Vec::new();
    let mut match_group = String::new();

    for entry in ruleset_content {
        if entry.rule_path.is_empty() {
            handle_inline_entry(entry, script, &mut match_group, &mut geoips, &mut rules);
            continue;
        }
        if let Some(meta) = handle_path_entry(
            entry,
            remote_path_prefix,
            script,
            clash_classical_ruleset,
            &mut seen_names,
            &mut rules,
        ) {
            groups.push(meta);
        }
    }

    let providers = emit::build_provider_entries(&groups, remote_path_prefix);
    let script_code = if script {
        Some(emit::emit_python_script(&groups, &geoips, &match_group))
    } else {
        None
    };
    ClashProvidersOutput {
        providers,
        rules,
        script_code,
    }
}

/// Extracts the stem of a file path or URL safely without truncating character 0.
pub(crate) fn find_file_name(path: &str) -> &str {
    let after_sep = match path.rfind(['/', '\\']) {
        Some(idx) => &path[idx + 1..],
        None => path,
    };
    match after_sep.rfind('.') {
        Some(dot) if dot > 0 => &after_sep[..dot],
        _ => after_sep,
    }
}

/// Escapes arbitrary text for safe embedding inside a double-quoted Python string literal.
pub(crate) fn escape_python_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn handle_inline_entry(
    entry: &RulesetContent,
    script: bool,
    match_group: &mut String,
    geoips: &mut Vec<(String, String)>,
    rules: &mut Vec<String>,
) {
    let Some(raw) = entry.rule_content.strip_prefix("[]") else {
        return;
    };
    let line = raw.trim();
    if line.is_empty() {
        return;
    }
    if script {
        handle_inline_script_entry(line, &entry.rule_group, match_group, geoips);
        return;
    }
    let rewritten = rewrite_final_to_match(line);
    let mut parts: Vec<&str> = rewritten.split(',').collect();
    if parts.len() >= 3 {
        let third = parts.remove(2);
        parts.insert(2, &entry.rule_group);
        parts.push(third);
    } else {
        parts.push(&entry.rule_group);
    }
    rules.push(parts.join(","));
}

fn handle_inline_script_entry(
    line: &str,
    rule_group: &str,
    match_group: &mut String,
    geoips: &mut Vec<(String, String)>,
) {
    let head = rule_type_token(line);
    if head == "MATCH" || head == "FINAL" {
        *match_group = rule_group.to_string();
        return;
    }
    if head != "GEOIP" {
        return;
    }
    if let Some((_, country)) = line.split_once(',') {
        let code = country.split(',').next().unwrap_or("").trim();
        if !code.is_empty() {
            geoips.push((code.to_string(), rule_group.to_string()));
        }
    }
}

fn unique_rule_name(rule_path: &str, seen: &mut HashSet<String>) -> String {
    let base = url_decode(find_file_name(rule_path));
    let mut candidate = base.clone();
    let mut idx = 2usize;
    while seen.contains(&candidate) {
        candidate = format!("{base} {idx}");
        idx += 1;
    }
    seen.insert(candidate.clone());
    candidate
}

fn handle_path_entry(
    entry: &RulesetContent,
    remote_path_prefix: &str,
    script: bool,
    clash_classical_ruleset: bool,
    seen_names: &mut HashSet<String>,
    rules: &mut Vec<String>,
) -> Option<GroupMeta> {
    let is_clash_native = matches!(
        entry.rule_type,
        RulesetType::ClashIpCidr | RulesetType::ClashDomain | RulesetType::ClashClassical
    );
    if is_clash_native {
        let name = unique_rule_name(&entry.rule_path, seen_names);
        if !script {
            rules.push(format!("RULE-SET,{name},{}", entry.rule_group));
        }
        return Some(GroupMeta {
            name,
            group: entry.rule_group.clone(),
            url: format!("*{}", entry.rule_path),
            rule_type: entry.rule_type,
            interval: entry.update_interval,
            has_domain: entry.rule_type == RulesetType::ClashDomain,
            has_ipcidr: entry.rule_type == RulesetType::ClashIpCidr,
            keywords: Vec::new(),
        });
    }

    let can_reference = !remote_path_prefix.is_empty()
        && (file_exist(&entry.rule_path, true) || is_link(&entry.rule_path));
    if !remote_path_prefix.is_empty() && !can_reference {
        return None;
    }
    let mut meta = GroupMeta {
        name: unique_rule_name(&entry.rule_path, seen_names),
        group: entry.rule_group.clone(),
        url: entry.rule_path_typed.clone(),
        rule_type: entry.rule_type,
        interval: entry.update_interval,
        ..GroupMeta::default()
    };

    if can_reference && clash_classical_ruleset {
        if !script {
            rules.push(format!("RULE-SET,{},{}", meta.name, entry.rule_group));
        }
        return Some(meta);
    }
    if entry.rule_content.is_empty() {
        return None;
    }

    let converted = convert_ruleset(&entry.rule_content, entry.rule_type);
    let has_no_resolve = scan_converted_rules(&converted, entry, script, &mut meta, rules);
    if !script {
        emit_non_script_provider_rules(&meta, &entry.rule_group, has_no_resolve, rules);
    }
    Some(meta)
}

fn scan_converted_rules(
    converted: &str,
    entry: &RulesetContent,
    script: bool,
    meta: &mut GroupMeta,
    rules: &mut Vec<String>,
) -> bool {
    let mut has_no_resolve = false;
    for raw_line in converted.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if is_comment_or_empty(line.trim()) {
            continue;
        }
        if let Some(rest) = line.strip_prefix("DOMAIN-KEYWORD,") {
            let mut parts = rest.split(',');
            let Some(keyword) = parts.next().map(str::trim) else {
                continue;
            };
            if script {
                meta.keywords.push(keyword.to_string());
            } else {
                let mut rule = format!("DOMAIN-KEYWORD,{keyword},{}", entry.rule_group);
                if let Some(opt) = parts.next() {
                    rule.push(',');
                    rule.push_str(opt);
                }
                rules.push(rule);
            }
        } else if line.starts_with("DOMAIN,") || line.starts_with("DOMAIN-SUFFIX,") {
            meta.has_domain = true;
        } else if line.starts_with("IP-CIDR,") || line.starts_with("IP-CIDR6,") {
            meta.has_ipcidr = true;
            if line.contains(",no-resolve") {
                has_no_resolve = true;
            }
        }
    }
    has_no_resolve
}

fn emit_non_script_provider_rules(
    meta: &GroupMeta,
    group: &str,
    has_no_resolve: bool,
    rules: &mut Vec<String>,
) {
    if meta.has_domain {
        rules.push(format!("RULE-SET,{} (Domain),{group}", meta.name));
    }
    if meta.has_ipcidr {
        if has_no_resolve {
            rules.push(format!("RULE-SET,{} (IP-CIDR),{group},no-resolve", meta.name));
        } else {
            rules.push(format!("RULE-SET,{} (IP-CIDR),{group}", meta.name));
        }
    }
    if !meta.has_domain && !meta.has_ipcidr {
        rules.push(format!("RULE-SET,{},{group}", meta.name));
    }
}
