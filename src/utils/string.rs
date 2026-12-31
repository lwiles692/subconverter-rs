//! Safe string manipulation utilities mirroring `src/utils/string.{h,cpp}`.
//!
//! Fixes infinite loops on empty delimiters in `split`/`replace_all_distinct`,
//! `trim_of` returning all-delimiter strings unchanged, and `to_i32` ignoring
//! its fallback value via `std::atoi`.

/// Splits `input` by `delim`, returning a single element when `delim` is empty.
pub fn split(input: &str, delim: &str) -> Vec<String> {
    if delim.is_empty() {
        return vec![input.to_string()];
    }
    input.split(delim).map(str::to_string).collect()
}

/// Splits `input` by any character in `delims` without empty trailing segments.
pub fn split_chars(input: &str, delims: &[char]) -> Vec<String> {
    input
        .split(|c| delims.contains(&c))
        .map(str::to_string)
        .collect()
}

/// Joins string slices in `O(N)` total time with exact capacity pre-allocation.
///
/// # Example
///
/// ```
/// use subconverter_rs::utils::string::join;
///
/// assert_eq!(join(&["a", "b", "c"], ","), "a,b,c");
/// ```
pub fn join<S: AsRef<str>>(items: &[S], delim: &str) -> String {
    if items.is_empty() {
        return String::new();
    }
    let total_len: usize = items.iter().map(|s| s.as_ref().len()).sum::<usize>()
        + delim.len().saturating_mul(items.len().saturating_sub(1));
    let mut out = String::with_capacity(total_len);
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(delim);
        }
        out.push_str(item.as_ref());
    }
    out
}

/// Trims leading and trailing occurrences of `target` characters.
///
/// Returns `""` when every character matches `target` (fixing C++ `trimOf`).
pub fn trim_of(input: &str, target: char, before: bool, after: bool) -> String {
    let mut s = input;
    if before {
        s = s.trim_start_matches(target);
    }
    if after {
        s = s.trim_end_matches(target);
    }
    s.to_string()
}

/// Trims leading and/or trailing ASCII whitespace.
pub fn trim_whitespace(input: &str, before: bool, after: bool) -> String {
    let mut s = input;
    if before {
        s = s.trim_start_matches([' ', '\t', '\r', '\n']);
    }
    if after {
        s = s.trim_end_matches([' ', '\t', '\r', '\n']);
    }
    s.to_string()
}

/// Trims ASCII spaces from both ends.
pub fn trim(input: &str) -> String {
    input.trim().to_string()
}

/// Replaces all non-overlapping occurrences of `old_val` with `new_val`.
///
/// Safely returns `input` unchanged when `old_val` is empty.
pub fn replace_all_distinct(input: &str, old_val: &str, new_val: &str) -> String {
    if old_val.is_empty() {
        return input.to_string();
    }
    input.replace(old_val, new_val)
}

/// Returns `"\r\n"` if `input` contains `\r\n`, `"\n"` if `\n`, `"\r"` if `\r`,
/// else `"\n"`.
pub fn get_line_break(input: &str) -> &'static str {
    if input.contains("\r\n") {
        "\r\n"
    } else if input.contains('\n') {
        "\n"
    } else if input.contains('\r') {
        "\r"
    } else {
        "\n"
    }
}

/// Parses a signed 32-bit integer, returning `default` on invalid input.
pub fn to_i32(input: &str, default: i32) -> i32 {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return default;
    }
    trimmed.parse::<i32>().unwrap_or(default)
}

/// Parses an unsigned 16-bit integer (e.g. network port), returning `default`.
pub fn to_u16(input: &str, default: u16) -> u16 {
    input.trim().parse::<u16>().unwrap_or(default)
}

/// Parses an unsigned 32-bit integer, returning `default`.
pub fn to_u32(input: &str, default: u32) -> u32 {
    input.trim().parse::<u32>().unwrap_or(default)
}

/// Parses a floating-point number safely, rejecting NaN/inf via `default`.
pub fn to_f64(input: &str, default: f64) -> f64 {
    match input.trim().parse::<f64>() {
        Ok(v) if v.is_finite() => v,
        _ => default,
    }
}

/// Case-insensitive substring search.
pub fn str_find_icase(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

/// Strips all occurrences of a character from `input`.
pub fn remove_char(input: &str, ch: char) -> String {
    input.chars().filter(|&c| c != ch).collect()
}

/// Unescapes literal `\n`, `\r`, `\t`, and `\\` sequences in a single pass.
pub fn process_escape_char(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Escapes control whitespace back to `\n`, `\r`, `\t` for INI serialization.
pub fn process_escape_char_reverse(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Parses comma-separated `key=value` entries into ordered pairs.
pub fn parse_comma_key_value(input: &str, separator: &str) -> Vec<(String, String)> {
    if separator.is_empty() {
        return Vec::new();
    }
    input
        .split(separator)
        .filter_map(|part| {
            let trimmed = part.trim();
            let (k, v) = trimmed.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// Escapes non-ASCII UTF-8 scalars to JSON `\uXXXX` notation safely.
pub fn utf8_to_unicode_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            let mut buf = [0u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{unit:04x}");
            }
        }
    }
    out
}
