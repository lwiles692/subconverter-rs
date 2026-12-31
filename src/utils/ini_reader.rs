//! Order-preserving INI reader/writer mirroring `src/utils/ini_reader/ini_reader.h`.
//!
//! Fixes C++ `INIReader` bugs: duplicate-section merge dropping items via
//! by-value copy, stale `lineSize`/`pos_equal` after unescaping, dangling cache
//! iterators, `get_first()` empty-vector crash, and `O(N)` linear lookups.

use std::collections::{BTreeMap, HashSet};

use crate::utils::file::{file_exist, file_get};
use crate::utils::string::{
    get_line_break, process_escape_char, process_escape_char_reverse, trim_whitespace,
};

/// Sentinel key used for raw lines stored via `store_any_line` or direct-save.
pub const NONAME_KEY: &str = "{NONAME}";

/// Section-order-preserving INI document supporting duplicate keys and direct-save.
#[derive(Debug, Clone, Default)]
pub struct IniReader {
    sections: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    section_order: Vec<String>,
    /// Keep empty `[section]` blocks in memory and on export.
    pub keep_empty_section: bool,
    /// Allow lines without `=` inside sections (stored under [`NONAME_KEY`]).
    pub store_any_line: bool,
    /// Collect key-value lines appearing before the first `[section]`.
    pub store_isolated_line: bool,
    /// Merge repeated `[section]` titles instead of erroring.
    pub allow_dup_section_titles: bool,
    /// Target section name for isolated top-of-file lines.
    pub isolated_items_section: String,
    /// Optional direct-save destination section used by `explodeSurge`.
    pub direct_save_section: String,
    direct_save_sections: HashSet<String>,
    excluded_sections: HashSet<String>,
    included_sections: HashSet<String>,
}

impl IniReader {
    /// Creates an empty [`IniReader`] with legacy-matching defaults.
    pub fn new() -> Self {
        Self {
            keep_empty_section: true,
            ..Self::default()
        }
    }

    /// Marks a section as raw direct-save (preserves comments and `=` lines).
    pub fn add_direct_save_section(&mut self, section: &str) {
        self.direct_save_sections.insert(section.to_string());
    }

    /// Restricts parsing to ignore the specified section.
    pub fn exclude_section(&mut self, section: &str) {
        self.excluded_sections.insert(section.to_string());
    }

    /// Restricts parsing to include only the specified section(s).
    pub fn include_section(&mut self, section: &str) {
        self.included_sections.insert(section.to_string());
    }

    /// Parses an INI file from disk (unscoped unless caller checks scope first).
    pub fn parse_file(&mut self, path: &str) -> Result<(), String> {
        if !file_exist(path, false) {
            return Err(format!("INI file not found: {path}"));
        }
        let content = file_get(path, false);
        self.parse(&content)
    }

    /// Parses INI text into structured sections and ordered keys.
    ///
    /// # Example
    ///
    /// ```
    /// use subconverter_rs::utils::ini_reader::IniReader;
    ///
    /// let mut ini = IniReader::new();
    /// ini.parse("[common]\napi_mode=true\n").unwrap();
    /// assert_eq!(ini.get("common", "api_mode"), "true");
    /// ```
    pub fn parse(&mut self, raw: &str) -> Result<(), String> {
        self.sections.clear();
        self.section_order.clear();

        let content = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let line_break = get_line_break(content);
        let mut cur_section = if self.store_isolated_line && !self.isolated_items_section.is_empty() {
            self.isolated_items_section.clone()
        } else {
            String::new()
        };
        let mut cur_items: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut in_direct = !cur_section.is_empty() && self.direct_save_sections.contains(&cur_section);

        for raw_line in content.split(line_break) {
            let trimmed_raw = trim_whitespace(raw_line, false, true);
            if !in_direct {
                if trimmed_raw.is_empty()
                    || trimmed_raw.starts_with(';')
                    || trimmed_raw.starts_with('#')
                    || trimmed_raw.starts_with("//")
                {
                    continue;
                }
            } else if trimmed_raw.is_empty() {
                continue;
            }

            if trimmed_raw.starts_with('[') && trimmed_raw.ends_with(']') && trimmed_raw.len() >= 2 {
                let next_sec = process_escape_char(&trimmed_raw[1..trimmed_raw.len() - 1]);
                self.flush_section(&cur_section, &mut cur_items)?;
                cur_section = next_sec;
                in_direct = self.direct_save_sections.contains(&cur_section);
                continue;
            }

            let line = if in_direct {
                trimmed_raw
            } else {
                process_escape_char(&trimmed_raw)
            };

            if cur_section.is_empty() {
                if !self.direct_save_section.is_empty() {
                    cur_section = self.direct_save_section.clone();
                    in_direct = self.direct_save_sections.contains(&cur_section);
                } else {
                    continue;
                }
            }

            if in_direct {
                cur_items
                    .entry(NONAME_KEY.to_string())
                    .or_default()
                    .push(line);
                continue;
            }

            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim().to_string();
                let val = v.strip_prefix(' ').unwrap_or(v).to_string();
                cur_items.entry(key).or_default().push(val);
            } else if self.store_any_line {
                cur_items
                    .entry(NONAME_KEY.to_string())
                    .or_default()
                    .push(line);
            }
        }

        self.flush_section(&cur_section, &mut cur_items)?;
        Ok(())
    }

    fn flush_section(
        &mut self,
        section: &str,
        items: &mut BTreeMap<String, Vec<String>>,
    ) -> Result<(), String> {
        if section.is_empty() {
            items.clear();
            return Ok(());
        }
        let excluded = self.excluded_sections.contains(section)
            || (!self.included_sections.is_empty() && !self.included_sections.contains(section));
        if excluded || (items.is_empty() && !self.keep_empty_section) {
            items.clear();
            return Ok(());
        }

        if let Some(existing) = self.sections.get_mut(section) {
            if !self.allow_dup_section_titles && !items.is_empty() {
                // Match forgiving real-world configs when merging isolated section.
                if section != self.isolated_items_section {
                    return Err(format!("duplicate section: {section}"));
                }
            }
            for (k, mut vals) in std::mem::take(items) {
                existing.entry(k).or_default().append(&mut vals);
            }
        } else {
            self.section_order.push(section.to_string());
            self.sections
                .insert(section.to_string(), std::mem::take(items));
        }
        Ok(())
    }

    /// Returns section names in first-seen order.
    pub fn get_section_names(&self) -> Vec<String> {
        self.section_order.clone()
    }

    /// Returns `true` when `section` exists.
    pub fn section_exist(&self, section: &str) -> bool {
        self.sections.contains_key(section)
    }

    /// Returns `true` when `key` exists inside `section`.
    pub fn item_exist(&self, section: &str, key: &str) -> bool {
        self.sections
            .get(section)
            .is_some_and(|m| m.contains_key(key))
    }

    /// Returns `true` when any key in `section` starts with `prefix`.
    pub fn item_prefix_exist(&self, section: &str, prefix: &str) -> bool {
        self.sections
            .get(section)
            .is_some_and(|m| m.keys().any(|k| k.starts_with(prefix)))
    }

    /// Returns the first value for `(section, key)`, or `""` when missing.
    pub fn get(&self, section: &str, key: &str) -> String {
        self.sections
            .get(section)
            .and_then(|m| m.get(key))
            .and_then(|v| v.first())
            .cloned()
            .unwrap_or_default()
    }

    /// Returns `true` when `section` contains `key`, assigning `out` if present.
    pub fn get_if_exist(&self, section: &str, key: &str, out: &mut String) -> bool {
        if let Some(val) = self
            .sections
            .get(section)
            .and_then(|m| m.get(key))
            .and_then(|v| v.first())
        {
            *out = val.clone();
            true
        } else {
            false
        }
    }

    /// Returns `get(section, key)` parsed as bool (`"true"`/`"1"`).
    pub fn get_bool(&self, section: &str, key: &str, default: bool) -> bool {
        match self.get(section, key).as_str() {
            "" => default,
            "true" | "1" | "yes" => true,
            "false" | "0" | "no" => false,
            _ => default,
        }
    }

    /// Returns all values in `section` whose key starts with `prefix`.
    pub fn get_all(&self, section: &str, prefix: &str) -> Vec<String> {
        let Some(map) = self.sections.get(section) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (k, vals) in map {
            if k.starts_with(prefix) {
                out.extend(vals.iter().cloned());
            }
        }
        out
    }

    /// Returns all `(key, value)` pairs stored in `section` in sorted-key order.
    pub fn get_items(&self, section: &str) -> Vec<(String, String)> {
        let Some(map) = self.sections.get(section) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (k, vals) in map {
            for v in vals {
                out.push((k.clone(), v.clone()));
            }
        }
        out
    }

    /// Appends a `(key, val)` pair to `section`, creating it if missing.
    pub fn set(&mut self, section: &str, key: &str, val: &str) {
        if !self.sections.contains_key(section) {
            self.section_order.push(section.to_string());
            self.sections.insert(section.to_string(), BTreeMap::new());
        }
        if let Some(map) = self.sections.get_mut(section) {
            map.entry(key.to_string())
                .or_default()
                .push(val.to_string());
        }
    }

    /// Removes all values for `key` inside `section`.
    pub fn erase(&mut self, section: &str, key: &str) {
        if let Some(map) = self.sections.get_mut(section) {
            map.remove(key);
        }
    }

    /// Removes an entire `section` while preserving order of remaining sections.
    pub fn erase_section(&mut self, section: &str) {
        self.sections.remove(section);
        self.section_order.retain(|s| s != section);
    }

    /// Empties all items inside `section` while keeping its original position in `section_order`.
    pub fn clear_section(&mut self, section: &str) {
        if let Some(map) = self.sections.get_mut(section) {
            map.clear();
        }
    }

    /// Serializes the INI document back to text in `section_order`.
    pub fn to_ini_string(&self) -> String {
        let mut out = String::new();
        for sec in &self.section_order {
            let Some(map) = self.sections.get(sec) else {
                continue;
            };
            if map.is_empty() && !self.keep_empty_section {
                continue;
            }
            out.push('[');
            out.push_str(sec);
            out.push_str("]\n");
            let is_direct = self.direct_save_sections.contains(sec);
            for (k, vals) in map {
                for v in vals {
                    if k == NONAME_KEY {
                        if is_direct {
                            out.push_str(v);
                        } else {
                            out.push_str(&process_escape_char_reverse(v));
                        }
                        out.push('\n');
                    } else {
                        out.push_str(k);
                        out.push('=');
                        out.push_str(&process_escape_char_reverse(v));
                        out.push('\n');
                    }
                }
            }
            out.push('\n');
        }
        out
    }
}
