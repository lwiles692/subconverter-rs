//! Shared helpers for Quantumult and Quantumult X exporters.
//!
//! Re-exports [`proxy_to_quan`] and [`proxy_to_quanx`] to preserve Wave 0 module paths.

use std::collections::HashSet;

use crate::generator::matcher::process_remark;
use crate::generator::ExtraSettings;
use crate::model::Proxy;
use crate::utils::base64::url_safe_base64_encode;
use crate::utils::TriBool;

pub use crate::generator::quan::proxy_to_quan;
pub use crate::generator::quanx::proxy_to_quanx;

/// Formats a defined [`TriBool`] as `"true"` or `"false"`.
pub(crate) fn tribool_flag(val: TriBool) -> &'static str {
    if val.get(false) {
        "true"
    } else {
        "false"
    }
}

/// Applies optional proxy-type prefixing and deduplicates `node.remark`.
pub(crate) fn prepare_remark(
    node: &mut Proxy,
    ext: &ExtraSettings,
    remarks_seen: &mut HashSet<String>,
) {
    if ext.append_proxy_type {
        node.remark = format!("[{}] {}", node.proxy_type.as_name(), node.remark);
    }
    process_remark(&mut node.remark, remarks_seen, true);
}

/// Formats an `ssr://` subscription URI with URL-safe Base64 fields.
///
/// Reused by both the Quantumult node-list exporter and [`crate::generator::single_ssd`].
pub(crate) fn format_ssr_uri(node: &Proxy) -> String {
    let payload = format!(
        "{}:{}:{}:{}:{}:{}/?group={}&remarks={}&obfsparam={}&protoparam={}",
        node.hostname,
        node.port,
        node.protocol,
        node.encrypt_method,
        node.obfs,
        url_safe_base64_encode(&node.password),
        url_safe_base64_encode(&node.group),
        url_safe_base64_encode(&node.remark),
        url_safe_base64_encode(&node.obfs_param),
        url_safe_base64_encode(&node.protocol_param),
    );
    format!("ssr://{}", url_safe_base64_encode(&payload))
}

/// Extracts a trailing comma-delimited option starting with `prefix` (e.g. `img-url`).
pub(crate) fn extract_trailing_option(raw: &str, prefix: &str) -> Option<String> {
    let mut parts = raw.split(',');
    let _first = parts.next()?;
    let last = parts.next_back()?.trim();
    last.starts_with(prefix).then(|| last.to_string())
}
