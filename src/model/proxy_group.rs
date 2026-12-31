//! Proxy group configuration types mirroring `src/config/proxygroup.h`.

use serde::{Deserialize, Serialize};

use crate::utils::TriBool;

/// Supported proxy group selection strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ProxyGroupType {
    #[default]
    Select,
    URLTest,
    LoadBalance,
    Fallback,
    Relay,
    SSID,
    Smart,
}

impl ProxyGroupType {
    /// Parses a group type string from INI/YAML/TOML configuration.
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "url-test" => Self::URLTest,
            "load-balance" => Self::LoadBalance,
            "fallback" => Self::Fallback,
            "relay" => Self::Relay,
            "ssid" => Self::SSID,
            "smart" => Self::Smart,
            _ => Self::Select,
        }
    }

    /// Returns the Clash/Surge canonical type string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::URLTest => "url-test",
            Self::LoadBalance => "load-balance",
            Self::Fallback => "fallback",
            Self::Relay => "relay",
            Self::SSID => "ssid",
            Self::Smart => "smart",
        }
    }
}

/// Load-balancing algorithm variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum BalanceStrategy {
    #[default]
    ConsistentHashing,
    RoundRobin,
}

impl BalanceStrategy {
    /// Parses a strategy name from config.
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "round-robin" => Self::RoundRobin,
            _ => Self::ConsistentHashing,
        }
    }

    /// Returns the canonical Clash string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ConsistentHashing => "consistent-hashing",
            Self::RoundRobin => "round-robin",
        }
    }
}

/// Full configuration for a single custom proxy group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGroupConfig {
    pub name: String,
    pub group_type: ProxyGroupType,
    pub proxies: Vec<String>,
    pub using_provider: Vec<String>,
    pub url: String,
    pub interval: i32,
    pub timeout: i32,
    pub tolerance: i32,
    pub strategy: BalanceStrategy,
    pub lazy: TriBool,
    pub disable_udp: TriBool,
    pub persistent: TriBool,
    pub evaluate_before_use: TriBool,
}

impl ProxyGroupConfig {
    /// Parses backtick-delimited INI syntax (`name\`type\`rule...\``).
    ///
    /// Fixes C++ `binding.h:240` omitting `ProxyGroupType::Smart` from URL/interval parsing.
    pub fn from_ini(line: &str) -> Option<Self> {
        let parts: Vec<&str> = line.split('`').collect();
        if parts.len() < 3 {
            return None;
        }
        let name = parts[0].to_string();
        let group_type = ProxyGroupType::parse(parts[1]);
        let needs_url = matches!(
            group_type,
            ProxyGroupType::URLTest
                | ProxyGroupType::LoadBalance
                | ProxyGroupType::Fallback
                | ProxyGroupType::Smart
        );
        let mut cfg = Self {
            name,
            group_type,
            ..Self::default()
        };

        let rules_end = if needs_url && parts.len() >= 5 {
            cfg.url = parts[parts.len() - 2].to_string();
            let times: Vec<&str> = parts[parts.len() - 1].split(',').collect();
            cfg.interval = times.first().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            cfg.timeout = times.get(1).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            cfg.tolerance = times.get(2).and_then(|s| s.trim().parse().ok()).unwrap_or(0);
            parts.len() - 2
        } else {
            parts.len()
        };

        for &item in &parts[2..rules_end] {
            if let Some(prov) = item.strip_prefix("!!PROVIDER=") {
                for p in prov.split(',').filter(|s| !s.is_empty()) {
                    cfg.using_provider.push(p.to_string());
                }
            } else {
                cfg.proxies.push(item.to_string());
            }
        }
        Some(cfg)
    }
}
