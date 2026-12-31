//! Node matcher, range filter, remark deduplication, and group generation helpers.
//!
//! Mirrors `matchRange`, `applyMatcher`, `processRemark`, and `groupGenerate`
//! from `src/generator/config/subexport.cpp` while fixing:
//! - Negative exclude parsing (`!-1` previously stripped `-` outside the capture).
//! - Exclusion reset bug (`!2,!3` and `1-5,!3` previously reset `match = true`).
//! - `!!INSERT=0` erroneously matching non-inserted nodes with `group_id == 0`.
//! - `!!TYPE=ANYTLS` crashing via `std::map::at()` on a missing key.
//! - Quadratic remark deduplication replaced by `O(1)` `HashSet` lookups.

use std::collections::HashSet;

use crate::model::{Proxy, ProxyGroupConfig};
use crate::utils::regexp::{reg_find, reg_match};

enum RangeToken {
    IncludeExact(i32),
    IncludeSpan(i32, i32),
    IncludeAtMost(i32),
    IncludeAtLeast(i32),
    ExcludeExact(i32),
    ExcludeSpan(i32, i32),
}

fn parse_span(raw: &str) -> Option<(i32, i32)> {
    let (a, b) = raw.split_once('-')?;
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let start = a.parse::<i32>().ok()?;
    let end = b.parse::<i32>().ok()?;
    if !a.bytes().all(|c| c.is_ascii_digit()) || !b.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((start, end))
}

fn parse_range_token(raw: &str) -> Option<RangeToken> {
    let tok = raw.trim();
    if tok.is_empty() {
        return None;
    }
    if let Some(rest) = tok.strip_prefix('!') {
        if let Some((a, b)) = parse_span(rest) {
            return Some(RangeToken::ExcludeSpan(a, b));
        }
        return rest.parse::<i32>().ok().map(RangeToken::ExcludeExact);
    }
    if let Some(num) = tok.strip_suffix('+') {
        if num.bytes().all(|c| c.is_ascii_digit()) && !num.is_empty() {
            return num.parse::<i32>().ok().map(RangeToken::IncludeAtLeast);
        }
        return None;
    }
    if let Some(num) = tok.strip_suffix('-') {
        if num.bytes().all(|c| c.is_ascii_digit()) && !num.is_empty() {
            return num.parse::<i32>().ok().map(RangeToken::IncludeAtMost);
        }
        return None;
    }
    if let Some((a, b)) = parse_span(tok) {
        return Some(RangeToken::IncludeSpan(a, b));
    }
    tok.parse::<i32>().ok().map(RangeToken::IncludeExact)
}

/// Evaluates a comma-separated numeric range expression against `target`.
///
/// Supported token forms: `-?\d+`, `A-B`, `!-?N`, `!A-B`, `N-` (`<= N`), and
/// `N+` (`>= N`). Exclusions always override inclusions regardless of token
/// order, and exclude-only expressions match every integer not excluded.
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::matcher::match_range;
///
/// assert!(match_range("1-5,!3", 4));
/// assert!(!match_range("1-5,!3", 3));
/// assert!(!match_range("1-5,!3", 8));
/// assert!(!match_range("!-1", -1));
/// assert!(match_range("!-1", 1));
/// assert!(!match_range("!2,!3", 2));
/// assert!(match_range("3+", 5));
/// assert!(match_range("3-", 2));
/// ```
pub fn match_range(range: &str, target: i32) -> bool {
    let mut has_include = false;
    let mut has_exclude = false;
    let mut included = false;
    let mut excluded = false;

    for raw in range.split(',') {
        let Some(token) = parse_range_token(raw) else {
            continue;
        };
        match token {
            RangeToken::IncludeExact(n) => {
                has_include = true;
                included |= target == n;
            }
            RangeToken::IncludeSpan(a, b) => {
                has_include = true;
                included |= target >= a && target <= b;
            }
            RangeToken::IncludeAtMost(n) => {
                has_include = true;
                included |= target <= n;
            }
            RangeToken::IncludeAtLeast(n) => {
                has_include = true;
                included |= target >= n;
            }
            RangeToken::ExcludeExact(n) => {
                has_exclude = true;
                excluded |= target == n;
            }
            RangeToken::ExcludeSpan(a, b) => {
                has_exclude = true;
                excluded |= target >= a && target <= b;
            }
        }
    }

    if !has_include && !has_exclude {
        return false;
    }
    if excluded {
        return false;
    }
    if has_include {
        included
    } else {
        true
    }
}

fn split_matcher_tail(rest: &str) -> (&str, String) {
    match rest.split_once("!!") {
        Some((target, tail)) => (target, tail.to_string()),
        None => (rest, String::new()),
    }
}

fn is_valid_range_chars(target: &str) -> bool {
    !target.is_empty()
        && target
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'!' | b',' | b' '))
}

/// Evaluates a `!!KEY=VALUE[!!remark_regex]` matcher against `node`.
///
/// Returns `(matched, trailing_remark_regex)`. Plain rules without a matcher
/// prefix return `(true, rule.to_string())`.
///
/// Note that `!!INSERT=` only matches inserted nodes (`node.group_id < 0`), so
/// `!!INSERT=0` never matches ordinary nodes with `group_id == 0`.
pub fn apply_matcher(rule: &str, node: &Proxy) -> (bool, String) {
    if let Some(rest) = rule.strip_prefix("!!GROUP=") {
        let (target, real_rule) = split_matcher_tail(rest);
        let matched = !target.is_empty() && reg_find(&node.group, target);
        return (matched, real_rule);
    }
    if let Some(rest) = rule.strip_prefix("!!GROUPID=") {
        let (target, real_rule) = split_matcher_tail(rest);
        let matched = is_valid_range_chars(target) && match_range(target, node.group_id);
        return (matched, real_rule);
    }
    if let Some(rest) = rule.strip_prefix("!!INSERT=") {
        let (target, real_rule) = split_matcher_tail(rest);
        if node.group_id >= 0 || !is_valid_range_chars(target) {
            return (false, real_rule);
        }
        return (match_range(target, node.group_id.saturating_neg()), real_rule);
    }
    if let Some(rest) = rule.strip_prefix("!!TYPE=") {
        let (target, real_rule) = split_matcher_tail(rest);
        let Some(type_name) = node.proxy_type.as_matcher_name() else {
            return (false, real_rule);
        };
        let matched = !target.is_empty() && reg_match(type_name, target);
        return (matched, real_rule);
    }
    if let Some(rest) = rule.strip_prefix("!!PORT=") {
        let (target, real_rule) = split_matcher_tail(rest);
        let matched = is_valid_range_chars(target) && match_range(target, i32::from(node.port));
        return (matched, real_rule);
    }
    if let Some(rest) = rule.strip_prefix("!!SERVER=") {
        let (target, real_rule) = split_matcher_tail(rest);
        let matched = !target.is_empty() && reg_find(&node.hostname, target);
        return (matched, real_rule);
    }
    (true, rule.to_string())
}

/// Sanitizes and deduplicates a node remark in `O(1)` amortized time.
///
/// Replaces `=` with `-`, optionally wraps comma-containing remarks in quotes
/// when `proc_comma` is `true`, and appends `" 2"`, `" 3"`, ... until unique
/// within `remarks_seen`.
pub fn process_remark(remark: &mut String, remarks_seen: &mut HashSet<String>, proc_comma: bool) {
    let mut s = remark.replace('=', "-");
    if proc_comma && s.contains(',') {
        s = format!("\"{s}\"");
    }
    let base = s.clone();
    let mut cnt = 2usize;
    while remarks_seen.contains(&s) {
        s = format!("{base} {cnt}");
        cnt += 1;
    }
    remarks_seen.insert(s.clone());
    *remark = s;
}

/// Appends node remarks (or `[]Literal` entries) matching `rule` to `filtered`.
///
/// Deduplicates against both pre-existing entries in `filtered` and newly added
/// remarks. Legacy `script:` rules are skipped safely when JS runtime is absent.
pub fn group_generate(rule: &str, nodes: &[Proxy], filtered: &mut Vec<String>, add_direct: bool) {
    let mut seen: HashSet<String> = filtered.iter().cloned().collect();
    group_generate_with_seen(rule, nodes, filtered, &mut seen, add_direct);
}

fn group_generate_with_seen(
    rule: &str,
    nodes: &[Proxy],
    filtered: &mut Vec<String>,
    seen: &mut HashSet<String>,
    add_direct: bool,
) {
    if let Some(literal) = rule.strip_prefix("[]") {
        if add_direct && seen.insert(literal.to_string()) {
            filtered.push(literal.to_string());
        }
        return;
    }
    if rule.starts_with("script:") {
        return;
    }
    if !rule.starts_with("!!") {
        let Some(re) = crate::utils::regexp::get_compiled_find(rule) else {
            return;
        };
        for node in nodes {
            if re.is_match(&node.remark) && seen.insert(node.remark.clone()) {
                filtered.push(node.remark.clone());
            }
        }
        return;
    }
    for node in nodes {
        let (matched, real_rule) = apply_matcher(rule, node);
        if !matched {
            continue;
        }
        let remark_ok = real_rule.is_empty() || reg_find(&node.remark, &real_rule);
        if remark_ok && seen.insert(node.remark.clone()) {
            filtered.push(node.remark.clone());
        }
    }
}

/// Resolves all member names for `group` against `nodes`, deduplicating results.
///
/// Falls back to `["DIRECT"]` when no members matched, `add_direct` is `true`,
/// and `group.using_provider` is empty.
pub fn resolve_group_members(
    group: &ProxyGroupConfig,
    nodes: &[Proxy],
    add_direct: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for rule in &group.proxies {
        group_generate_with_seen(rule, nodes, &mut out, &mut seen, add_direct);
    }
    if out.is_empty() && add_direct && group.using_provider.is_empty() {
        out.push("DIRECT".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProxyType;

    fn sample_node(remark: &str, group: &str, group_id: i32, ptype: ProxyType, port: u16) -> Proxy {
        Proxy {
            remark: remark.to_string(),
            group: group.to_string(),
            group_id,
            proxy_type: ptype,
            hostname: "hk.example.com".to_string(),
            port,
            ..Proxy::default()
        }
    }

    #[test]
    fn match_range_fixes_cpp_bugs() {
        assert!(match_range("0", 0));
        assert!(match_range("-2", -2));
        assert!(!match_range("!-1", -1));
        assert!(match_range("!-1", 1));
        assert!(!match_range("!2,!3", 2));
        assert!(!match_range("!2,!3", 3));
        assert!(match_range("!2,!3", 4));
        assert!(!match_range("1-5,!3", 3));
        assert!(!match_range("1-5,!3", 8));
        assert!(match_range("1-5,!3", 4));
        assert!(!match_range("!2-4,1-5", 3));
        assert!(match_range("10-", 10));
        assert!(match_range("10-", 5));
        assert!(!match_range("10-", 11));
        assert!(match_range("10+", 10));
        assert!(match_range("10+", 99));
        assert!(!match_range("10+", 9));
        assert!(!match_range("", 0));
    }

    #[test]
    fn apply_matcher_handles_anytls_and_insert_zero() {
        let anytls = sample_node("HK-AnyTLS", "G1", 0, ProxyType::AnyTLS, 443);
        assert_eq!(apply_matcher("!!TYPE=ANYTLS!!HK", &anytls), (true, "HK".to_string()));
        assert_eq!(apply_matcher("!!INSERT=0", &anytls), (false, String::new()));

        let inserted = sample_node("Ins-1", "G0", -1, ProxyType::Shadowsocks, 8388);
        assert_eq!(apply_matcher("!!INSERT=1", &inserted), (true, String::new()));
        assert_eq!(apply_matcher("!!GROUPID=0", &inserted), (false, String::new()));
        assert_eq!(apply_matcher("!!PORT=8000-9000", &inserted), (true, String::new()));
        assert_eq!(apply_matcher("!!SERVER=example\\.com", &inserted), (true, String::new()));
        assert_eq!(apply_matcher("!!GROUP=G0!!Ins", &inserted), (true, "Ins".to_string()));
    }

    #[test]
    fn group_resolution_dedups_and_falls_back() {
        let nodes = vec![
            sample_node("HK-01", "P", 0, ProxyType::Shadowsocks, 443),
            sample_node("JP-01", "P", 0, ProxyType::VMess, 443),
        ];
        let grp = ProxyGroupConfig {
            name: "Proxy".to_string(),
            proxies: vec!["[]AUTO".to_string(), "HK".to_string(), ".*".to_string()],
            ..ProxyGroupConfig::default()
        };
        assert_eq!(resolve_group_members(&grp, &nodes, true), vec!["AUTO", "HK-01", "JP-01"]);

        let empty_grp = ProxyGroupConfig {
            name: "Empty".to_string(),
            proxies: vec!["US".to_string()],
            ..ProxyGroupConfig::default()
        };
        assert_eq!(resolve_group_members(&empty_grp, &nodes, true), vec!["DIRECT"]);
    }
}
