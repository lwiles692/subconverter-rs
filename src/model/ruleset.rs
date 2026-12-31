//! Ruleset configuration and resolved content types mirroring `src/config/ruleset.h`.

use serde::{Deserialize, Serialize};

/// Format classification of a ruleset source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum RulesetType {
    #[default]
    Surge,
    QuanX,
    ClashDomain,
    ClashIpCidr,
    ClashClassical,
}

impl RulesetType {
    /// Parses a prefix tag (`clash-domain:`, `clash-ipcidr:`, etc.) and returns
    /// the detected type plus the remaining URL/path.
    pub fn split_prefix(raw: &str) -> (Self, &str) {
        if let Some(rest) = raw.strip_prefix("clash-domain:") {
            (Self::ClashDomain, rest)
        } else if let Some(rest) = raw.strip_prefix("clash-ipcidr:") {
            (Self::ClashIpCidr, rest)
        } else if let Some(rest) = raw.strip_prefix("clash-classic:") {
            (Self::ClashClassical, rest)
        } else if let Some(rest) = raw.strip_prefix("quanx:") {
            (Self::QuanX, rest)
        } else if let Some(rest) = raw.strip_prefix("surge:") {
            (Self::Surge, rest)
        } else {
            (Self::Surge, raw)
        }
    }

    /// Returns the canonical prefix tag string (e.g. `"clash-domain:"`).
    pub fn prefix_str(self) -> &'static str {
        match self {
            Self::Surge => "surge:",
            Self::QuanX => "quanx:",
            Self::ClashDomain => "clash-domain:",
            Self::ClashIpCidr => "clash-ipcidr:",
            Self::ClashClassical => "clash-classic:",
        }
    }
}

/// Configured ruleset entry before fetching its body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetConfig {
    pub group: String,
    pub url: String,
    pub interval: i32,
}

impl Default for RulesetConfig {
    fn default() -> Self {
        Self {
            group: String::new(),
            url: String::new(),
            interval: 86400,
        }
    }
}

impl RulesetConfig {
    /// Parses INI syntax `Group,[type:]URL[,interval]` or `Group,[]INLINE`.
    pub fn from_ini(line: &str) -> Option<Self> {
        let (group, rest) = line.split_once(',')?;
        let group = group.trim().to_string();
        if rest.starts_with("[]") {
            return Some(Self {
                group,
                url: rest.to_string(),
                interval: 86400,
            });
        }
        let mut interval = 86400;
        let url = if let Some((u, tail)) = rest.rsplit_once(',') {
            if let Ok(parsed) = tail.trim().parse::<i32>() {
                interval = parsed;
                u.to_string()
            } else {
                rest.to_string()
            }
        } else {
            rest.to_string()
        };
        Some(Self {
            group,
            url,
            interval,
        })
    }
}

/// Materialized ruleset content ready for export rendering.
#[derive(Debug, Clone, Default)]
pub struct RulesetContent {
    pub rule_group: String,
    pub rule_path: String,
    pub rule_path_typed: String,
    pub rule_type: RulesetType,
    pub rule_content: String,
    pub update_interval: i32,
}
