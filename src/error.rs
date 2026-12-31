//! Unified error types for the Safe Rust `subconverter` backend.
//!
//! All subsystems return [`SubError`] instead of throwing C++ exceptions or
//! aborting on null pointers, out-of-bounds indices, or malformed configs.

use thiserror::Error;

/// Domain error covering parsing, conversion, configuration, templates, and I/O.
#[derive(Debug, Error)]
pub enum SubError {
    /// Failed to parse a subscription link, config, or structured document.
    #[error("parse error: {0}")]
    Parse(String),

    /// Failed to validate or resolve a requested target or parameter.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// Access denied by API mode, token check, or scope boundary enforcement.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Requested local resource or profile was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// Template compilation or evaluation error.
    #[error("template error: {0}")]
    Template(String),

    /// Invalid regular expression pattern.
    #[error("regex error: {0}")]
    Regex(String),

    /// Filesystem or path error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Outbound HTTP fetch error.
    #[error("network error: {0}")]
    Network(String),

    /// Configuration loading or schema error.
    #[error("config error: {0}")]
    Config(String),

    /// Unrecognized or unsupported conversion failure.
    #[error("internal error: {0}")]
    Internal(String),
}

/// Convenience result alias using [`SubError`].
pub type SubResult<T> = Result<T, SubError>;
