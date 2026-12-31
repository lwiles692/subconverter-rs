//! Scoped filesystem helpers mirroring `src/utils/file.{h,cpp}`.
//!
//! Fixes C++ null-`FILE*` crashes in `fileWrite()`, negative `ftell()` crashes
//! in `fileGet()`, and prefix-confusion / symlink path traversal bypasses.

use std::fs;
use std::path::{Component, Path, PathBuf};

/// Checks whether a relative path stays strictly inside the current directory.
///
/// Rejects absolute paths, drive prefixes, and any `..` parent traversal
/// component while allowing innocent filenames containing `..` (like `a..b`).
///
/// # Example
///
/// ```
/// use subconverter_rs::utils::file::is_in_scope;
///
/// assert!(is_in_scope("rules/LocalAreaNetwork.list"));
/// assert!(!is_in_scope("../etc/passwd"));
/// assert!(!is_in_scope("/etc/passwd"));
/// ```
pub fn is_in_scope(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') {
        return false;
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return false;
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return false;
        }
    }
    // Reject Windows drive-relative paths like "C:foo" or "C:/bar".
    let bytes = path.as_bytes();
    !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// Checks whether `target` resolves inside `scope_dir` via canonicalization.
///
/// Never allows an empty `scope_dir` to disable boundary checking.
pub fn is_path_within_dir(target: &str, scope_dir: &str) -> bool {
    if scope_dir.is_empty() || target.is_empty() {
        return false;
    }
    let Ok(canon_scope) = fs::canonicalize(scope_dir) else {
        return false;
    };
    let Ok(canon_target) = fs::canonicalize(target) else {
        return false;
    };
    canon_target.starts_with(&canon_scope)
}

/// Returns `true` when `path` exists as a regular file (respecting `scope_limit`).
pub fn file_exist(path: &str, scope_limit: bool) -> bool {
    if path.is_empty() {
        return false;
    }
    if scope_limit && !is_in_scope(path) {
        return false;
    }
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

/// Reads a regular file into UTF-8 text (lossy), enforcing `scope_limit`.
pub fn file_get(path: &str, scope_limit: bool) -> String {
    if !file_exist(path, scope_limit) {
        return String::new();
    }
    if scope_limit {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        if let (Ok(canon_cwd), Ok(canon_target)) = (fs::canonicalize(&cwd), fs::canonicalize(path))
        {
            if !canon_target.starts_with(&canon_cwd) {
                return String::new();
            }
        } else {
            return String::new();
        }
    }
    fs::read(path)
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

/// Writes `content` to `path`, creating parent directories when missing.
///
/// Returns `Ok(())` on success (fixing C++ `fileWrite()` null-`FILE*` crash).
pub fn file_write(path: &str, content: &str, overwrite: bool) -> std::io::Result<()> {
    let target = Path::new(path);
    if !overwrite && target.exists() {
        return Ok(());
    }
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(target, content.as_bytes())
}

/// Copies a file from `src` to `dst`, creating destination parent directories.
pub fn file_copy(src: &str, dst: &str) -> std::io::Result<u64> {
    let dst_path = Path::new(dst);
    if let Some(parent) = dst_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::copy(src, dst_path)
}
