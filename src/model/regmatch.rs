//! Regex match/replace rule configuration mirroring `src/config/regmatch.h`.

use serde::{Deserialize, Serialize};

/// A rename, emoji, or userinfo regex matching rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegexMatchConfig {
    /// Match pattern (or `!!GROUP=...` / `!!TYPE=...` matcher prefix).
    pub match_pattern: String,
    /// Replacement text or emoji token.
    pub replace: String,
    /// Optional legacy script tag (ignored when JS runtime is disabled).
    pub script: String,
}

impl RegexMatchConfig {
    /// Parses INI delimiter syntax (`pattern<delim>replacement`).
    ///
    /// Also recognizes both `script:` and documented `!!script:` prefixes
    /// (fixing C++ `binding.h:341` mismatch).
    pub fn from_ini(line: &str, delim: char) -> Self {
        if let Some(s) = line
            .strip_prefix("!!script:")
            .or_else(|| line.strip_prefix("script:"))
        {
            return Self {
                script: s.to_string(),
                ..Self::default()
            };
        }
        if let Some((m, r)) = line.split_once(delim) {
            Self {
                match_pattern: m.to_string(),
                replace: r.to_string(),
                script: String::new(),
            }
        } else {
            Self {
                match_pattern: line.to_string(),
                replace: String::new(),
                script: String::new(),
            }
        }
    }
}
