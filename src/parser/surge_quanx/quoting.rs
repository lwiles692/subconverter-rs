//! Surge/Surfboard `[Proxy]` double-quote handling shared by every protocol parser.
//!
//! Splits lines on commas outside quoted values (with `\"`/`\\` escapes), falls
//! back to plain splitting on an unterminated quote, and canonicalizes tokens
//! (`key = "v"` -> `key=v`) before they reach the per-protocol builders.

use std::borrow::Cow;

fn can_open_quote(token_prefix: &str) -> bool {
    if token_prefix.trim().is_empty() {
        return true;
    }
    token_prefix
        .split_once('=')
        .is_some_and(|(_, after_eq)| after_eq.trim().is_empty())
}

/// Splits on `delim` outside double-quoted values (`\"`/`\\` escapes honored).
///
/// An unterminated quote does not swallow the rest of the line: the tokens from
/// the unclosed quote onward fall back to plain `delim` splitting.
pub(super) fn split_respecting_quotes(input: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;

    for (idx, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            if in_quotes {
                in_quotes = false;
            } else if can_open_quote(&input[start..idx]) {
                in_quotes = true;
            }
        } else if ch == delim && !in_quotes {
            parts.push(&input[start..idx]);
            start = idx + ch.len_utf8();
        }
    }
    if in_quotes {
        parts.extend(input[start..].split(delim));
    } else {
        parts.push(&input[start..]);
    }
    parts
}

/// Decodes a fully double-quoted value, or returns `None` when `raw` is not
/// wrapped in one matching pair of quotes (e.g. `"a"|X:"b"` stays verbatim).
fn decode_quoted(raw: &str) -> Option<String> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                // The closing quote was escaped: not a complete quoted value.
                None => return None,
            },
            '"' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

/// Strips surrounding double quotes and decodes `\"` and `\\` escapes.
///
/// Values that are not one complete quoted string are returned unchanged.
fn unquote_surge_value(raw: &str) -> String {
    decode_quoted(raw).unwrap_or_else(|| raw.to_string())
}

/// Normalizes one split `[Proxy]` token for every protocol parser: trims it,
/// canonicalizes `key = value` to `key=value`, and unquotes either a bare quoted
/// token or a quoted value. Whitespace inside quotes is preserved verbatim.
pub(super) fn normalize_token(token: &str) -> Cow<'_, str> {
    let token = token.trim();
    if token.starts_with('"') {
        return Cow::Owned(unquote_surge_value(token));
    }
    let Some((k, v)) = token.split_once('=') else {
        return Cow::Borrowed(token);
    };
    let (key, val) = (k.trim(), v.trim());
    if let Some(decoded) = decode_quoted(val) {
        Cow::Owned(format!("{key}={decoded}"))
    } else if key.len() == k.len() && val.len() == v.len() {
        Cow::Borrowed(token)
    } else {
        Cow::Owned(format!("{key}={val}"))
    }
}
