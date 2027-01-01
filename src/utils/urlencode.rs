//! RFC 3986 percent-encoding and decoding matching `src/utils/urlencode.cpp`.
//!
//! Fixes signed-`char` UB in `<cctype>` calls, rejects non-hex `%GG` escapes
//! instead of silently corrupting bytes, and handles trailing `%` safely.

/// Percent-encodes `input`, keeping ASCII alphanumerics and `-_.~` literal.
///
/// # Example
///
/// ```
/// use subconverter_rs::utils::urlencode::{url_encode, url_decode};
///
/// let enc = url_encode("HK 节点/1");
/// assert_eq!(url_decode(&enc), "HK 节点/1");
/// ```
pub fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + input.len() / 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Decodes RFC 3986 percent-encoded text without converting `+` to space.
///
/// Invalid `%` sequences (trailing `%`, `%X`, or non-hex digits) are preserved
/// verbatim rather than truncating or emitting corrupted bytes.
///
/// # Example
///
/// ```
/// use subconverter_rs::utils::urlencode::percent_decode;
///
/// assert_eq!(percent_decode("abc+def%20%2B"), "abc+def +");
/// ```
pub fn percent_decode(input: &str) -> String {
    decode_percent_impl(input, false)
}

/// Decodes form-style percent-encoded text (`+` becomes space).
///
/// Invalid `%` sequences (trailing `%`, `%X`, or non-hex digits) are preserved
/// verbatim rather than truncating or emitting corrupted bytes.
pub fn url_decode(input: &str) -> String {
    decode_percent_impl(input, true)
}

fn decode_percent_impl(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Extracts the first query parameter value for `key` from a raw query string.
///
/// Splits each pair on the *first* `=` only, avoiding `cpp-httplib`'s bug that
/// corrupted unencoded `=` characters inside parameter values.
pub fn get_url_arg(query: &str, key: &str) -> String {
    let query = query.strip_prefix('?').unwrap_or(query);
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        if k == key {
            return v.to_string();
        }
    }
    String::new()
}

/// Parses a raw query string into ordered `(key, decoded_value)` pairs.
///
/// Preserves keys and splits on the first `=` so values may contain `=`.
pub fn parse_query_pairs(query: &str) -> Vec<(String, String)> {
    let query = query.strip_prefix('?').unwrap_or(query);
    let mut out = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        out.push((url_decode(k), url_decode(v)));
    }
    out
}

/// Joins `(key, value)` pairs into a query string, percent-encoding values only.
pub fn join_arguments(args: &[(String, String)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in args.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(&url_encode(v));
    }
    out
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
