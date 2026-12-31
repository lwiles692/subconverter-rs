//! Lowercase hexadecimal MD5 digest helper using the pure Safe Rust `md-5` crate.

use md5::{Digest, Md5};

/// Computes the 32-character lowercase hexadecimal MD5 digest of `input`.
///
/// # Example
///
/// ```
/// use subconverter_rs::utils::md5::md5_hex;
///
/// assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
/// ```
pub fn md5_hex(input: &str) -> String {
    let digest = Md5::digest(input.as_bytes());
    let mut hex = String::with_capacity(32);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
