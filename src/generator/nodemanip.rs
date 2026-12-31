//! Node filtering, renaming, emoji tagging, and sorting pipeline.
//!
//! Executes hot passes over the contiguous Struct-of-Arrays [`ProxyTable`]
//! projection and uses cached SIMD [`CompiledBatch`](crate::utils::regexp::CompiledBatch)
//! `RegexSet` matchers (scanning ~94 plain emoji rules in a single DFA pass per node).
//!
//! Fixes legacy C++ UB:
//! - `filterNodes()` invalidated-iterator UB via `ProxyTable::compact_into`.
//! - `removeEmoji()` out-of-bounds reads on short strings and UTF-8 slicing.
//! - `preprocessNodes()` strict-weak-ordering UB via total `str::cmp`.

use std::sync::Arc;

use crate::generator::matcher::apply_matcher;
use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyTable, RegexMatchConfig};
use crate::utils::regexp::{
    get_compiled_batch, get_compiled_replace, reg_find, CompiledBatch, CompiledRegex,
};

struct PreparedRename {
    pattern: String,
    is_matcher: bool,
    compiled: Option<Arc<CompiledRegex>>,
    replacement: String,
}

fn prepare_renames(rename_array: &[RegexMatchConfig]) -> Vec<PreparedRename> {
    let mut out = Vec::with_capacity(rename_array.len());
    for rule in rename_array {
        if !rule.script.is_empty() {
            continue;
        }
        let is_matcher = rule.match_pattern.starts_with("!!");
        let compiled = if is_matcher {
            None
        } else {
            get_compiled_replace(&rule.match_pattern, true)
        };
        out.push(PreparedRename {
            pattern: rule.match_pattern.clone(),
            is_matcher,
            compiled,
            replacement: normalize_backrefs(&rule.replace),
        });
    }
    out
}

enum EmojiPlan {
    /// All active emoji rules are plain regexes — scan in ONE SIMD `RegexSet` pass!
    Batch {
        batch: Arc<CompiledBatch>,
        replacements: Vec<String>,
    },
    /// Contains at least one `!!GROUP=`/`!!TYPE=` matcher prefix.
    Mixed,
}

fn prepare_emojis(emoji_array: &[RegexMatchConfig]) -> Option<EmojiPlan> {
    if emoji_array.is_empty() {
        return None;
    }
    let has_matcher = emoji_array
        .iter()
        .any(|r| r.script.is_empty() && !r.replace.is_empty() && r.match_pattern.starts_with("!!"));
    if has_matcher {
        return Some(EmojiPlan::Mixed);
    }
    let mut patterns = Vec::with_capacity(emoji_array.len());
    let mut replacements = Vec::with_capacity(emoji_array.len());
    for rule in emoji_array {
        if rule.script.is_empty() && !rule.replace.is_empty() && !rule.match_pattern.is_empty() {
            patterns.push(rule.match_pattern.clone());
            replacements.push(rule.replace.clone());
        }
    }
    if patterns.is_empty() {
        return None;
    }
    Some(EmojiPlan::Batch {
        batch: get_compiled_batch(&patterns),
        replacements,
    })
}

fn matches_filter_rule(rule: &str, node: &Proxy) -> bool {
    let (matched, real_rule) = apply_matcher(rule, node);
    matched && (real_rule.is_empty() || reg_find(&node.remark, &real_rule))
}

fn has_matcher_prefix(rules: &[String]) -> bool {
    rules.iter().any(|r| r.starts_with("!!"))
}

/// Filters `nodes` in place in `O(N)` time using the SoA [`ProxyTable`] alive
/// bitmap and SIMD [`RegexSet`](regex::RegexSet) batch matching when rules are
/// plain regexes.
pub fn filter_nodes(
    nodes: &mut Vec<Proxy>,
    exclude_remarks: &[String],
    include_remarks: &[String],
    group_id: i32,
) {
    if exclude_remarks.is_empty() && include_remarks.is_empty() {
        for (idx, node) in nodes.iter_mut().enumerate() {
            node.id = idx as u32;
            node.group_id = group_id;
        }
        return;
    }

    let plain_filters = !has_matcher_prefix(exclude_remarks) && !has_matcher_prefix(include_remarks);
    let mut table = if plain_filters {
        ProxyTable::take_remarks(nodes)
    } else {
        ProxyTable::from_proxies(nodes)
    };
    if plain_filters {
        let excl_batch = (!exclude_remarks.is_empty()).then(|| get_compiled_batch(exclude_remarks));
        let incl_batch = (!include_remarks.is_empty()).then(|| get_compiled_batch(include_remarks));
        for (idx, remark) in table.remarks.iter().enumerate() {
            let excluded = excl_batch.as_ref().is_some_and(|b| b.any_match(remark));
            let included = incl_batch.as_ref().is_none_or(|b| b.any_match(remark));
            table.alive[idx] = !excluded && included;
        }
        table.restore_remarks(nodes);
    } else {
        for (idx, node) in nodes.iter().enumerate() {
            let excluded = exclude_remarks.iter().any(|r| matches_filter_rule(r, node));
            let included = include_remarks.is_empty()
                || include_remarks.iter().any(|r| matches_filter_rule(r, node));
            table.alive[idx] = !excluded && included;
        }
    }
    table.compact_into(nodes, group_id);
}

/// Strips leading 4-byte UTF-8 emoji sequences starting with `0xF0 0x9F`.
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::nodemanip::remove_emoji;
///
/// assert_eq!(remove_emoji("🇭🇰 HK-01"), "HK-01");
/// assert_eq!(remove_emoji("🇭🇰"), "🇭🇰");
/// assert_eq!(remove_emoji(""), "");
/// assert_eq!(remove_emoji("x"), "x");
/// ```
pub fn remove_emoji(remark: &str) -> String {
    let mut rest = remark;
    loop {
        let bytes = rest.as_bytes();
        if bytes.len() >= 4 && bytes[0] == 0xF0 && bytes[1] == 0x9F && rest.is_char_boundary(4) {
            rest = &rest[4..];
        } else {
            break;
        }
    }
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        remark.trim().to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_backrefs(replacement: &str) -> String {
    let mut out = String::with_capacity(replacement.len());
    let mut chars = replacement.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(&next) = chars.peek() {
                if next.is_ascii_digit() && next != '0' {
                    chars.next();
                    let followed_by_word = chars
                        .peek()
                        .is_some_and(|w| w.is_ascii_alphanumeric() || *w == '_');
                    if followed_by_word {
                        out.push_str("${");
                        out.push(next);
                        out.push('}');
                    } else {
                        out.push('$');
                        out.push(next);
                    }
                    continue;
                }
                if next == '\\' {
                    out.push_str("\\\\");
                    chars.next();
                    continue;
                }
            }
        }
        out.push(c);
    }
    out
}

fn apply_prepared_renames(remark: &mut String, node: &Proxy, renames: &[PreparedRename]) {
    if renames.is_empty() {
        return;
    }
    let original = remark.clone();
    for rule in renames {
        if !rule.is_matcher {
            if let Some(ref re) = rule.compiled {
                re.replace_in_place(remark, &rule.replacement, true);
            }
            continue;
        }
        let (matched, real_rule) = apply_matcher(&rule.pattern, node);
        if matched && !real_rule.is_empty() {
            if let Some(re) = get_compiled_replace(&real_rule, true) {
                re.replace_in_place(remark, &rule.replacement, true);
            }
        }
    }
    if remark.is_empty() {
        *remark = original;
    }
}

fn apply_emoji_mixed(remark: &str, node: &Proxy, emoji_array: &[RegexMatchConfig]) -> String {
    for rule in emoji_array {
        if !rule.script.is_empty() || rule.replace.is_empty() {
            continue;
        }
        let (matched, real_rule) = apply_matcher(&rule.match_pattern, node);
        if matched && !real_rule.is_empty() && reg_find(remark, &real_rule) {
            return format!("{} {remark}", rule.replace);
        }
    }
    remark.to_string()
}

/// Runs the preprocessing pipeline over the SoA [`ProxyTable`] remarks column
/// using SIMD [`CompiledBatch`] emoji scanning and loop-hoisted rename regexes.
pub fn preprocess_nodes(nodes: &mut [Proxy], ext: &ExtraSettings) {
    let renames = prepare_renames(&ext.rename_array);
    let emoji_plan = if ext.add_emoji {
        prepare_emojis(&ext.emoji_array)
    } else {
        None
    };

    let mut table = ProxyTable::take_remarks(nodes);
    for (idx, remark) in table.remarks.iter_mut().enumerate() {
        if ext.remove_emoji {
            *remark = remove_emoji(remark);
        }
        apply_prepared_renames(remark, &nodes[idx], &renames);
        match emoji_plan {
            Some(EmojiPlan::Batch { ref batch, ref replacements }) => {
                if let Some(hit) = batch.first_match_index(remark) {
                    let emoji = &replacements[hit];
                    let mut next = String::with_capacity(emoji.len() + 1 + remark.len());
                    next.push_str(emoji);
                    next.push(' ');
                    next.push_str(remark);
                    *remark = next;
                }
            }
            Some(EmojiPlan::Mixed) => {
                *remark = apply_emoji_mixed(remark, &nodes[idx], &ext.emoji_array);
            }
            None => {}
        }
    }
    table.restore_remarks(nodes);

    if ext.sort_flag {
        nodes.sort_by(|a, b| a.remark.cmp(&b.remark));
    }
}
