#![forbid(unsafe_code)]
//! Safe Rust port of `subconverter` (`v0.9.0`).
//!
//! This crate re-implements the complete proxy subscription conversion
//! pipeline in 100% Safe Rust (`#![forbid(unsafe_code)]`):
//!
//! - [`utils`]: `TriBool`, Base64, URL encoding, string helpers, network/IP checks,
//!   cached SIMD regex engine, `IniReader`, scoped file I/O, and MD5 hashing.
//! - [`model`]: Strongly typed [`model::Proxy`] (with zero uninitialized fields),
//!   Struct-of-Arrays [`model::ProxyTable`], [`model::ProxyGroupConfig`],
//!   [`model::RulesetConfig`], and [`model::RegexMatchConfig`].
//! - [`parser`]: Multi-format parsers for URI links, SIP008, SSD, V2RayN, Netch,
//!   SSTap, Clash YAML, Surge/Surfboard/Loon INI, Quantumult X, and subscription info.
//! - [`generator`]: Node filtering/preprocessing, matcher evaluation, rule conversion,
//!   `minijinja` template rendering, and exporters for all 11+ client formats.
//! - [`config`]: Preference (`pref.{ini,yml,toml}`) and external config loaders with
//!   scoped `!!import:` resolution.
//! - [`server`]: Thread-safe `axum` HTTP server, `reqwest` client with TLS verification
//!   and cache, and `-g`/`--gen` CLI artifact generator.
//!
//! # Example
//!
//! ```
//! use subconverter_rs::utils::TriBool;
//!
//! let mut flag = TriBool::parse("true");
//! assert_eq!(flag.get(false), true);
//! flag.define(TriBool::from_bool(false));
//! assert_eq!(flag.get(false), true);
//! ```

/// Version string (defaults to `v<CARGO_PKG_VERSION>`, overridable via `SUBCONVERTER_VERSION`).
pub const VERSION: &str = match option_env!("SUBCONVERTER_VERSION") {
    Some(v) => v,
    None => concat!("v", env!("CARGO_PKG_VERSION")),
};

pub mod config;
pub mod error;
pub mod generator;
pub mod model;
pub mod parser;
pub mod server;
pub mod utils;

pub use error::{SubError, SubResult};
