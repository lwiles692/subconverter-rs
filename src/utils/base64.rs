//! Base64 and URL-safe Base64 codecs matching `src/utils/base64/base64.cpp`.
//!
//! Uses the thread-safe, zero-`unsafe` `base64` crate (eliminating the C++ data
//! race on lazy `static unsigned char dtable[256]` initialization).

use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};

/// Encodes bytes using standard RFC 4648 Base64 with `=` padding.
///
/// # Example
///
/// ```
/// use subconverter_rs::utils::base64::{base64_encode, base64_decode};
///
/// let encoded = base64_encode("hello");
/// assert_eq!(encoded, "aGVsbG8=");
/// assert_eq!(base64_decode(&encoded, false), "hello");
/// ```
pub fn base64_encode(input: &str) -> String {
    STANDARD.encode(input.as_bytes())
}

/// Encodes raw bytes using standard RFC 4648 Base64 with `=` padding.
pub fn base64_encode_bytes(input: &[u8]) -> String {
    STANDARD.encode(input)
}

/// Encodes input using URL-safe Base64 without trailing `=` padding.
pub fn url_safe_base64_encode(input: &str) -> String {
    URL_SAFE_NO_PAD.encode(input.as_bytes())
}

/// Converts standard Base64 text to URL-safe unpadded Base64.
pub fn url_safe_base64_apply(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '+' => out.push('-'),
            '/' => out.push('_'),
            '=' => {}
            other => out.push(other),
        }
    }
    out
}

/// Converts URL-safe Base64 text back to standard alphabet without re-padding.
pub fn url_safe_base64_reverse(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '-' => out.push('+'),
            '_' => out.push('/'),
            other => out.push(other),
        }
    }
    out
}

/// Decodes Base64 (accepting missing padding and optionally URL-safe alphabet).
///
/// Returns decoded bytes lossily converted to UTF-8, or an empty string only if
/// input is empty. Falls back to legacy byte-preserving behavior for mixed
/// inputs containing whitespace or line breaks inside Base64 blobs.
pub fn base64_decode(input: &str, accept_urlsafe: bool) -> String {
    let bytes = base64_decode_bytes(input, accept_urlsafe);
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Decodes Base64 directly into raw bytes.
pub fn base64_decode_bytes(input: &str, accept_urlsafe: bool) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    // Truncate at first '=' matching C++ decoder semantics.
    let prefix = input.split('=').next().unwrap_or(input);
    let normalized: String = prefix
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match (accept_urlsafe, b) {
            (true, b'-') => '+',
            (true, b'_') => '/',
            _ => b as char,
        })
        .collect();

    if let Ok(decoded) = STANDARD_NO_PAD.decode(normalized.as_bytes()) {
        return decoded;
    }
    if accept_urlsafe {
        if let Ok(decoded) = URL_SAFE_NO_PAD.decode(prefix.trim().as_bytes()) {
            return decoded;
        }
        if let Ok(decoded) = URL_SAFE.decode(input.trim().as_bytes()) {
            return decoded;
        }
    }
    if let Ok(decoded) = STANDARD.decode(input.trim().as_bytes()) {
        return decoded;
    }
    // Legacy fallback: handle embedded non-base64 bytes like C++ base64.cpp.
    decode_legacy_lenient(input, accept_urlsafe)
}

/// Decodes URL-safe Base64 text (accepting both standard and URL-safe alphabets).
pub fn url_safe_base64_decode(input: &str) -> String {
    base64_decode(input, true)
}

fn decode_val(b: u8, accept_urlsafe: bool) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        b'-' if accept_urlsafe => Some(62),
        b'_' if accept_urlsafe => Some(63),
        _ => None,
    }
}

fn decode_legacy_lenient(input: &str, accept_urlsafe: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4 + 4);
    let mut buf = [0u8; 4];
    let mut idx = 0usize;
    for b in input.bytes() {
        if b == b'=' {
            break;
        }
        if let Some(val) = decode_val(b, accept_urlsafe) {
            buf[idx] = val;
            idx += 1;
            if idx == 4 {
                out.push((buf[0] << 2) | (buf[1] >> 4));
                out.push(((buf[1] & 0x0f) << 4) | (buf[2] >> 2));
                out.push(((buf[2] & 0x03) << 6) | buf[3]);
                idx = 0;
            }
        } else {
            out.push(b);
            idx = 0;
        }
    }
    if idx == 2 {
        out.push((buf[0] << 2) | (buf[1] >> 4));
    } else if idx == 3 {
        out.push((buf[0] << 2) | (buf[1] >> 4));
        out.push(((buf[1] & 0x0f) << 4) | (buf[2] >> 2));
    }
    out
}
