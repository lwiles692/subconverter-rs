//! Safe Rust regex engine mirroring `src/utils/regexp.{h,cpp}`.
//!
//! Uses a dual-tier thread-safe cache (`OnceLock<RwLock<HashMap<...>>>`):
//! - Standard patterns compile to linear-time SIMD `regex::Regex` / `regex::RegexSet`.
//! - Lookaround/backreference patterns (e.g. `(?<!North\s)` in `emoji.txt`)
//!   fall back to `fancy-regex` guarded by a lookaround-stripped necessary-condition
//!   SIMD `regex::Regex` prefilter so non-matching strings never backtrack.

mod batch;

pub use batch::CompiledBatch;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use batch::{normalize_pcre2_ascii, strip_lookarounds};

/// ReDoS guard matching legacy literal blacklist checks.
pub(crate) const REDOS_BLACKLIST: &[&str] = &["(.*)*", "(.+)+", "(a+)+"];

const MODE_FIND: u8 = 0;
const MODE_ANCHORED: u8 = 1;
const MODE_NOMULTILINE: u8 = 2;

/// Dual-tier compiled regular expression (linear-time SIMD `regex` or guarded `fancy-regex`).
pub enum CompiledRegex {
    Fast(regex::Regex),
    Fancy {
        re: fancy_regex::Regex,
        prefilter: Option<regex::Regex>,
    },
}

impl CompiledRegex {
    /// Compiles `pattern` into the fastest supported engine.
    pub fn compile(pattern: &str) -> Option<Self> {
        let norm = normalize_pcre2_ascii(pattern);
        if let Ok(re) = regex::Regex::new(&norm) {
            return Some(Self::Fast(re));
        }
        let re = fancy_regex::Regex::new(pattern).ok()?;
        let prefilter = strip_lookarounds(pattern)
            .map(|s| normalize_pcre2_ascii(&s))
            .and_then(|s| regex::Regex::new(&s).ok());
        Some(Self::Fancy { re, prefilter })
    }

    /// Returns `true` when this pattern matches anywhere inside `text`.
    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Fast(re) => re.is_match(text),
            Self::Fancy { re, prefilter } => {
                if prefilter.as_ref().is_some_and(|p| !p.is_match(text)) {
                    return false;
                }
                re.is_match(text).unwrap_or(false)
            }
        }
    }

    /// Replaces the first or all matches with `replacement`.
    pub fn replace(&self, text: &str, replacement: &str, global: bool) -> String {
        match (self, global) {
            (Self::Fast(re), true) => re.replace_all(text, replacement).into_owned(),
            (Self::Fast(re), false) => re.replace(text, replacement).into_owned(),
            (Self::Fancy { re, .. }, true) => re.replace_all(text, replacement).into_owned(),
            (Self::Fancy { re, .. }, false) => re.replace(text, replacement).into_owned(),
        }
    }

    /// Replaces in place only when at least one match occurred (zero alloc on miss).
    pub fn replace_in_place(&self, text: &mut String, replacement: &str, global: bool) {
        if let Self::Fancy { prefilter: Some(p), .. } = self {
            if !p.is_match(text) {
                return;
            }
        }
        let updated = match (self, global) {
            (Self::Fast(re), true) => re.replace_all(text, replacement),
            (Self::Fast(re), false) => re.replace(text, replacement),
            (Self::Fancy { re, .. }, true) => re.replace_all(text, replacement),
            (Self::Fancy { re, .. }, false) => re.replace(text, replacement),
        };
        if let std::borrow::Cow::Owned(next) = updated {
            *text = next;
        }
    }
}

type RegexCacheMap = HashMap<(String, u8), Option<Arc<CompiledRegex>>>;
type BatchCacheMap = HashMap<Vec<String>, Arc<CompiledBatch>>;

fn regex_cache() -> &'static RwLock<RegexCacheMap> {
    static CACHE: OnceLock<RwLock<RegexCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn batch_cache() -> &'static RwLock<BatchCacheMap> {
    static CACHE: OnceLock<RwLock<BatchCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Returns a cached [`CompiledBatch`] for `patterns` (compiling once globally).
pub fn get_compiled_batch(patterns: &[String]) -> Arc<CompiledBatch> {
    if let Ok(guard) = batch_cache().read() {
        if let Some(entry) = guard.get(patterns) {
            return entry.clone();
        }
    }
    let compiled = Arc::new(CompiledBatch::compile(patterns));
    if let Ok(mut guard) = batch_cache().write() {
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(patterns.to_vec(), compiled.clone());
    }
    compiled
}

/// Convenience helper checking whether any pattern in `patterns` matches `text`.
pub fn batch_any_match(patterns: &[String], text: &str) -> bool {
    !patterns.is_empty() && get_compiled_batch(patterns).any_match(text)
}

/// Returns the cached multiline [`CompiledRegex`] for hot loops outside node iteration.
pub fn get_compiled_find(pattern: &str) -> Option<Arc<CompiledRegex>> {
    if pattern.is_empty() {
        return None;
    }
    get_compiled(pattern, MODE_FIND)
}

/// Returns the cached replacement [`CompiledRegex`] (multiline or single-line).
pub fn get_compiled_replace(pattern: &str, multiline: bool) -> Option<Arc<CompiledRegex>> {
    if pattern.is_empty() {
        return None;
    }
    let mode = if multiline { MODE_FIND } else { MODE_NOMULTILINE };
    get_compiled(pattern, mode)
}

fn get_compiled(pattern: &str, mode: u8) -> Option<Arc<CompiledRegex>> {
    let key = (pattern.to_string(), mode);
    if let Ok(guard) = regex_cache().read() {
        if let Some(entry) = guard.get(&key) {
            return entry.clone();
        }
    }
    let full = match mode {
        MODE_ANCHORED => format!("(?m)^(?:{pattern})$"),
        MODE_NOMULTILINE => pattern.to_string(),
        _ => format!("(?m){pattern}"),
    };
    let compiled = CompiledRegex::compile(&full).map(Arc::new);
    if let Ok(mut guard) = regex_cache().write() {
        if guard.len() > 8192 {
            guard.clear();
        }
        guard.insert(key, compiled.clone());
    }
    compiled
}

/// Returns `true` when `pattern` is not explicitly blacklisted and compiles.
pub fn reg_valid(pattern: &str) -> bool {
    !REDOS_BLACKLIST.contains(&pattern) && get_compiled(pattern, MODE_FIND).is_some()
}

/// Returns `true` if `pattern` matches the entire `text` (multiline anchors).
///
/// # Example
///
/// ```
/// use subconverter_rs::utils::regexp::{reg_find, reg_match};
///
/// assert!(reg_match("HK-01", r"HK-\d+"));
/// assert!(!reg_match("prefix HK-01", r"HK-\d+"));
/// assert!(reg_find("prefix HK-01", r"HK-\d+"));
/// ```
pub fn reg_match(text: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    get_compiled(pattern, MODE_ANCHORED).is_some_and(|re| re.is_match(text))
}

/// Returns `true` if `pattern` matches anywhere in `text` (multiline mode).
pub fn reg_find(text: &str, pattern: &str) -> bool {
    get_compiled_find(pattern).is_some_and(|re| re.is_match(text))
}

/// Replaces matches of `pattern` in `text` with `replacement`.
pub fn reg_replace(
    text: &str,
    pattern: &str,
    replacement: &str,
    global: bool,
    multiline: bool,
) -> String {
    if text.is_empty() || pattern.is_empty() {
        return text.to_string();
    }
    get_compiled_replace(pattern, multiline)
        .map(|re| re.replace(text, replacement, global))
        .unwrap_or_else(|| text.to_string())
}

/// Returns capture groups from the first match (`groups[0]` is the full match).
pub fn reg_get_captures(text: &str, pattern: &str) -> Option<Vec<String>> {
    let re = get_compiled_find(pattern)?;
    match re.as_ref() {
        CompiledRegex::Fast(r) => {
            let caps = r.captures(text)?;
            Some(
                (0..caps.len())
                    .map(|i| caps.get(i).map_or("", |m| m.as_str()).to_string())
                    .collect(),
            )
        }
        CompiledRegex::Fancy { re: r, prefilter } => {
            if prefilter.as_ref().is_some_and(|p| !p.is_match(text)) {
                return None;
            }
            let caps = r.captures(text).ok()??;
            Some(
                (0..caps.len())
                    .map(|i| caps.get(i).map_or("", |m| m.as_str()).to_string())
                    .collect(),
            )
        }
    }
}

/// Returns flattened captures from all matches of `pattern` in `text`.
pub fn reg_get_all_match(text: &str, pattern: &str, group_only: bool) -> Vec<String> {
    let Some(re) = get_compiled_find(pattern) else {
        return Vec::new();
    };
    let start = usize::from(group_only);
    let mut out = Vec::new();
    match re.as_ref() {
        CompiledRegex::Fast(r) => {
            for caps in r.captures_iter(text) {
                for i in start..caps.len() {
                    if let Some(m) = caps.get(i) {
                        out.push(m.as_str().to_string());
                    }
                }
            }
        }
        CompiledRegex::Fancy { re: r, prefilter } => {
            if prefilter.as_ref().is_some_and(|p| !p.is_match(text)) {
                return out;
            }
            for caps in r.captures_iter(text).flatten() {
                for i in start..caps.len() {
                    if let Some(m) = caps.get(i) {
                        out.push(m.as_str().to_string());
                    }
                }
            }
        }
    }
    out
}

/// Trims leading and trailing Unicode whitespace (fixing C++ greedy `regTrim`).
pub fn reg_trim(text: &str) -> String {
    text.trim().to_string()
}

/// Returns `true` if `pattern` matches the literal ReDoS blacklist.
pub fn is_blacklisted_regex(pattern: &str) -> bool {
    REDOS_BLACKLIST.contains(&pattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookaround_prefilter_preserves_korea_rule_semantics() {
        let pat = r"(?i:(?<!North\s)(\bK[O]?R\d*\b|Korea|首尔|韩|韓))";
        let re = CompiledRegex::compile(&format!("(?m){pat}")).unwrap();
        assert!(re.is_match("South Korea"));
        assert!(re.is_match("KR-01"));
        assert!(!re.is_match("North Korea"));
        assert!(!re.is_match("DE-01"));

        let batch = CompiledBatch::compile(&["HK".to_string(), pat.to_string()]);
        assert_eq!(batch.first_match_index("South Korea"), Some(1));
        assert_eq!(batch.first_match_index("KR-01"), Some(1));
        assert_eq!(batch.first_match_index("North Korea"), None);
        assert_eq!(batch.first_match_index("DE-01"), None);
    }

    #[test]
    fn normalize_pcre2_ascii_rewrites_shorthands_safely() {
        assert_eq!(
            normalize_pcre2_ascii(r"\bHK\d+\s+港[\d\w]+"),
            r"(?-u:\b)HK[0-9]+[ \t\n\r\x0b\x0c]+港[0-9A-Za-z0-9_]+"
        );
        assert_eq!(normalize_pcre2_ascii(r"\u0041\B\w"), r"\u0041(?-u:\B)[A-Za-z0-9_]");
    }
}
