//! PCRE2-faithful ASCII shorthand normalization, lookaround-stripping prefilter,
//! and two-tier SIMD [`RegexSet`] batch matcher.
//!
//! Legacy C++ PCRE2 compiles with `PCRE2_UTF | PCRE2_MULTILINE | PCRE2_ALT_BSUX`
//! (without `PCRE2_UCP`), so `\b`, `\B`, `\d`, `\w`, and `\s` are ASCII-only.
//! Normalizing those shorthands before calling Rust's `regex` crate avoids
//! 140k-codepoint Unicode tables and unlocks fast SIMD lazy-DFA execution.

use std::sync::Arc;

use regex::{RegexSet, RegexSetBuilder};

use super::{CompiledRegex, REDOS_BLACKLIST};

const HEAD_LIMIT: usize = 8;
const DFA_SIZE_LIMIT: usize = 16 * 1024 * 1024;
const REGEX_SIZE_LIMIT: usize = 32 * 1024 * 1024;

/// Rewrites `\b`, `\B`, `\d`, `\w`, `\s` to ASCII-only forms matching PCRE2 without `PCRE2_UCP`.
///
/// Only pass the returned string to Rust's `regex` crate; always pass the original
/// pattern to `fancy-regex` so inline `(?-u:...)` flags are never rejected.
pub(super) fn normalize_pcre2_ascii(pattern: &str) -> String {
    let bytes = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut i = 0usize;
    let mut in_class = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match (in_class, next) {
                (false, b'b') => out.push_str("(?-u:\\b)"),
                (false, b'B') => out.push_str("(?-u:\\B)"),
                (false, b'd') => out.push_str("[0-9]"),
                (false, b'w') => out.push_str("[A-Za-z0-9_]"),
                (false, b's') => out.push_str("[ \\t\\n\\r\\x0b\\x0c]"),
                (true, b'd') => out.push_str("0-9"),
                (true, b'w') => out.push_str("A-Za-z0-9_"),
                (true, b's') => out.push_str(" \\t\\n\\r\\x0b\\x0c"),
                _ => {
                    let ch_len = utf8_char_len(bytes, i + 1);
                    out.push_str(&pattern[i..i + 1 + ch_len]);
                    i += 1 + ch_len;
                    continue;
                }
            }
            i += 2;
            continue;
        }
        if b == b'[' && !in_class {
            in_class = true;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b']' && in_class {
            in_class = false;
            out.push(']');
            i += 1;
            continue;
        }
        let ch_len = utf8_char_len(bytes, i);
        out.push_str(&pattern[i..i + ch_len]);
        i += ch_len;
    }

    out
}

/// Strips balanced lookaround assertions (`(?=...)`, `(?!...)`, `(?<=...)`, `(?<!...)`)
/// while respecting escapes and `[...]` character classes.
///
/// Returns `None` if the pattern contains backreferences (`\1`..`\9`), unbalanced
/// delimiters, or becomes empty after stripping.
pub(super) fn strip_lookarounds(pattern: &str) -> Option<String> {
    let bytes = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0usize;
    let mut in_class = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            let next = bytes[i + 1];
            if !in_class && (b'1'..=b'9').contains(&next) {
                return None;
            }
            let ch_len = utf8_char_len(bytes, i + 1);
            out.push_str(&pattern[i..i + 1 + ch_len]);
            i += 1 + ch_len;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            let ch_len = utf8_char_len(bytes, i);
            out.push_str(&pattern[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        if b == b'[' {
            in_class = true;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b'(' && is_lookaround_prefix(&bytes[i..]) {
            i = skip_balanced_group(bytes, i)?;
            continue;
        }
        let ch_len = utf8_char_len(bytes, i);
        out.push_str(&pattern[i..i + ch_len]);
        i += ch_len;
    }

    if in_class || out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn is_lookaround_prefix(slice: &[u8]) -> bool {
    slice.starts_with(b"(?=")
        || slice.starts_with(b"(?!")
        || slice.starts_with(b"(?<=")
        || slice.starts_with(b"(?<!")
}

fn utf8_char_len(bytes: &[u8], idx: usize) -> usize {
    let b = bytes[idx];
    if b < 0x80 {
        1
    } else if b & 0xE0 == 0xC0 {
        2.min(bytes.len() - idx)
    } else if b & 0xF0 == 0xE0 {
        3.min(bytes.len() - idx)
    } else {
        4.min(bytes.len() - idx)
    }
}

fn skip_balanced_group(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    let mut depth = 1usize;
    let mut in_class = false;
    while i < bytes.len() && depth > 0 {
        let b = bytes[i];
        if b == b'\\' {
            i += 2;
            continue;
        }
        if in_class {
            if b == b']' {
                in_class = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'[' => in_class = true,
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    if depth == 0 { Some(i) } else { None }
}

/// Two-tier batch matcher: short-circuiting head (`0..8`) + SIMD ASCII `RegexSet` tail (`8..`).
pub struct CompiledBatch {
    head: Vec<(usize, Arc<CompiledRegex>)>,
    tail_set: Option<RegexSet>,
    tail_has_unprefiltered: bool,
    tail_entries: Vec<(usize, Arc<CompiledRegex>)>,
}

impl CompiledBatch {
    /// Compiles a slice of multiline patterns into a cached two-tier matcher.
    pub fn compile(patterns: &[String]) -> Self {
        let mut head = Vec::with_capacity(HEAD_LIMIT.min(patterns.len()));
        let mut tail_pats = Vec::new();
        let mut tail_entries = Vec::new();
        let mut tail_has_unprefiltered = false;

        for (idx, pat) in patterns.iter().enumerate() {
            if pat.is_empty() || REDOS_BLACKLIST.contains(&pat.as_str()) {
                continue;
            }
            let full = format!("(?m){pat}");
            let norm = normalize_pcre2_ascii(&full);
            let (compiled, pre_pat) = if let Ok(re) = regex::Regex::new(&norm) {
                (Arc::new(CompiledRegex::Fast(re)), Some(norm))
            } else if let Ok(re) = fancy_regex::Regex::new(&full) {
                let stripped = strip_lookarounds(&full).map(|s| normalize_pcre2_ascii(&s));
                let prefilter = stripped.as_deref().and_then(|s| regex::Regex::new(s).ok());
                let pre_ok = prefilter.is_some();
                (
                    Arc::new(CompiledRegex::Fancy { re, prefilter }),
                    if pre_ok { stripped } else { None },
                )
            } else {
                continue;
            };

            if head.len() < HEAD_LIMIT {
                head.push((idx, compiled));
            } else {
                if let Some(p) = pre_pat {
                    tail_pats.push(p);
                } else {
                    tail_has_unprefiltered = true;
                }
                tail_entries.push((idx, compiled));
            }
        }

        let tail_set = if tail_has_unprefiltered || tail_pats.is_empty() {
            None
        } else {
            RegexSetBuilder::new(tail_pats.iter())
                .dfa_size_limit(DFA_SIZE_LIMIT)
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .ok()
        };
        if tail_set.is_none() && !tail_entries.is_empty() {
            tail_has_unprefiltered = true;
        }

        Self {
            head,
            tail_set,
            tail_has_unprefiltered,
            tail_entries,
        }
    }

    /// Returns `true` if any pattern in the batch matches `text`.
    pub fn any_match(&self, text: &str) -> bool {
        self.first_match_index(text).is_some()
    }

    /// Returns the lowest original pattern index matching `text`.
    pub fn first_match_index(&self, text: &str) -> Option<usize> {
        for (idx, re) in &self.head {
            if re.is_match(text) {
                return Some(*idx);
            }
        }
        if self.tail_entries.is_empty() {
            return None;
        }
        if !self.tail_has_unprefiltered {
            if let Some(ref set) = self.tail_set {
                if !set.is_match(text) {
                    return None;
                }
                for pos in set.matches(text) {
                    let (idx, re) = &self.tail_entries[pos];
                    if matches!(re.as_ref(), CompiledRegex::Fast(_)) || re.is_match(text) {
                        return Some(*idx);
                    }
                }
                return None;
            }
        }
        for (idx, re) in &self.tail_entries {
            if re.is_match(text) {
                return Some(*idx);
            }
        }
        None
    }
}
