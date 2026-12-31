//! Scoped `!!import:` and TOML table-array `import` snippet expansion helpers.
//!
//! Mirrors `importItems()` in `src/handler/settings.cpp` while fixing:
//! - Stale `content` buffer reuse across loop iterations (fresh binding per item).
//! - Unscoped traversal when callers pass `scope_limit = true`.
//! - Shared `rsplit_once` regex-match parser avoiding splits inside `{1,3}` or `\|`.

use crate::model::RegexMatchConfig;
use crate::utils::file::{file_exist, file_get};

/// Expands single-level `!!import:<path>` entries in `items` in place.
///
/// Each import allocates a fresh content buffer so a failed or denied import can
/// never re-emit the previous file's contents. Blank lines and `;`, `#`, or `//`
/// comment lines are skipped. Remote URLs are intentionally skipped here to
/// prevent blocking SSRF during synchronous config loading.
///
/// # Example
///
/// ```
/// use subconverter_rs::config::import::import_items;
///
/// let mut items = vec!["keep-me".to_string(), "!!import:../etc/passwd".to_string()];
/// import_items(&mut items, true);
/// assert_eq!(items, vec!["keep-me"]);
/// ```
pub fn import_items(items: &mut Vec<String>, scope_limit: bool) {
    let mut result = Vec::with_capacity(items.len());
    for item in std::mem::take(items) {
        let Some(pos) = item.find("!!import:") else {
            result.push(item);
            continue;
        };
        let path = item[pos + "!!import:".len()..].trim();
        let content = load_scoped_text(path, scope_limit);
        if content.is_empty() {
            continue;
        }
        for raw in content.split('\n') {
            let line = raw.trim_end_matches('\r');
            if is_skippable_line(line) {
                continue;
            }
            for seg in line.split('\r') {
                if !is_skippable_line(seg) {
                    result.push(seg.to_string());
                }
            }
        }
    }
    *items = result;
}

/// Expands single-level `{ import = "<path>" }` entries inside a TOML array.
///
/// Uses a fresh buffer per item, enforces `scope_limit`, and appends entries
/// from `import_key` inside the imported TOML document.
pub fn import_toml_items(items: &mut Vec<toml::Value>, import_key: &str, scope_limit: bool) {
    let mut result = Vec::with_capacity(items.len());
    for item in std::mem::take(items) {
        let import_path = item
            .as_table()
            .and_then(|t| t.get("import"))
            .and_then(toml::Value::as_str)
            .map(str::trim)
            .map(str::to_string);
        let Some(path) = import_path else {
            result.push(item);
            continue;
        };
        let content = load_scoped_text(&path, scope_limit);
        if content.is_empty() {
            continue;
        }
        let Ok(doc) = toml::from_str::<toml::Table>(&content) else {
            continue;
        };
        if let Some(arr) = doc.get(import_key).and_then(toml::Value::as_array) {
            result.extend(arr.iter().cloned());
        }
    }
    *items = result;
}

/// Parses `pattern<delim>replacement` using the *last* delimiter occurrence.
///
/// Matches C++ `INIBinding::from<RegexMatchConfig>` (`rfind`) so patterns
/// containing `\|` (stream rules) or `{1,3}` (emoji rules) stay intact.
pub(crate) fn parse_regmatch_ini(line: &str, delim: char) -> RegexMatchConfig {
    if let Some(script) = line
        .strip_prefix("!!script:")
        .or_else(|| line.strip_prefix("script:"))
    {
        return RegexMatchConfig {
            script: script.to_string(),
            ..RegexMatchConfig::default()
        };
    }
    match line.rsplit_once(delim) {
        Some((m, r)) => RegexMatchConfig {
            match_pattern: m.to_string(),
            replace: r.to_string(),
            script: String::new(),
        },
        None => RegexMatchConfig {
            match_pattern: line.to_string(),
            replace: String::new(),
            script: String::new(),
        },
    }
}

/// Normalizes INI/YAML/TOML `log_level` strings (promoting `print_debug_info`).
pub(crate) fn normalize_log_level(raw: &str, print_debug_info: bool) -> String {
    if print_debug_info {
        return "verbose".to_string();
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "warn" | "warning" => "warn".to_string(),
        "error" => "error".to_string(),
        "fatal" => "fatal".to_string(),
        "verbose" => "verbose".to_string(),
        "debug" => "debug".to_string(),
        _ => "info".to_string(),
    }
}

fn load_scoped_text(path: &str, scope_limit: bool) -> String {
    if path.is_empty() || !file_exist(path, scope_limit) {
        return String::new();
    }
    file_get(path, scope_limit)
}

fn is_skippable_line(line: &str) -> bool {
    line.is_empty() || line.starts_with(';') || line.starts_with('#') || line.starts_with("//")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn import_items_resets_buffer_and_enforces_scope() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("ok.txt");
        fs::write(&good, "; comment\n# hash\n// slash\n\nline1\r\nline2\n").unwrap();

        let mut items = vec![
            format!("!!import:{}", good.display()),
            "!!import:/nonexistent/should_not_leak.txt".to_string(),
            "literal".to_string(),
        ];
        import_items(&mut items, false);
        assert_eq!(items, vec!["line1", "line2", "literal"]);

        let mut scoped = vec![format!("!!import:{}", good.display()), "keep".to_string()];
        import_items(&mut scoped, true);
        assert_eq!(scoped, vec!["keep"]);
    }

    #[test]
    fn parse_regmatch_ini_uses_last_delimiter() {
        let stream = parse_regmatch_ini(r"^剩余流量：(.*?)\|总流量：(.*)$|total=$2&left=$1", '|');
        assert_eq!(stream.match_pattern, r"^剩余流量：(.*?)\|总流量：(.*)$");
        assert_eq!(stream.replace, "total=$2&left=$1");
    }
}
