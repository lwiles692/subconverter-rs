//! Subscription and single-link proxy parsers mirroring `src/parser/`.
//!
//! Dispatches URI schemes (`ss://`, `ssr://`, `vmess://`, `vmess1://`,
//! `trojan://`, `snell://`, `socks://`, `tg://`, `Netch://`, `hysteria2://`, `hy2://`,
//! `anytls://`, `http://`, `https://`, `data:`), structured JSON configs
//! (SIP008, SSR Windows/libev, V2RayN, SS-Android, SSTap, Netch), SSD links,
//! Clash YAML (via linear block scanning to eliminate C++ ReDoS), Surge/Loon/
//! QuanX INI, and Base64 subscription blobs.
//!
//! # Example
//!
//! ```
//! use subconverter_rs::model::{Proxy, ProxyType};
//! use subconverter_rs::parser::explode;
//!
//! let mut node = Proxy::default();
//! let ok = explode("trojan://secret@example.com:443?sni=example.com#HK", &mut node);
//! assert!(ok);
//! assert_eq!(node.proxy_type, ProxyType::Trojan);
//! assert_eq!(node.hostname, "example.com");
//! assert_eq!(node.port, 443);
//! ```

pub mod clash;
pub mod info;
pub mod ss_ssr;
pub mod surge_quanx;
pub mod trojan_misc;
pub(crate) mod uri_common;
mod uri_netch;
mod uri_ss_conf;
mod uri_vmess_conf;
pub mod vless;
pub mod vmess;

#[cfg(test)]
mod uri_tests;

use crate::model::{Proxy, ProxyType};
use crate::utils::base64::url_safe_base64_decode;
use crate::utils::network::is_link;
use crate::utils::regexp::reg_find;

/// Parses a single proxy URI link into `node`, returning `true` on success.
///
/// Resets `node` to [`Proxy::default`] before dispatching so callers reusing
/// a buffer never observe stale fields from prior calls.
pub fn explode(link: &str, node: &mut Proxy) -> bool {
    *node = Proxy::default();
    let link = link.trim();
    if link.starts_with("ssr://") {
        ss_ssr::explode_ssr(link, node);
    } else if link.starts_with("vmess://") || link.starts_with("vmess1://") {
        vmess::explode_vmess(link, node);
    } else if link.starts_with("vless://") {
        vless::explode_vless(link, node);
    } else if link.starts_with("ss://") {
        ss_ssr::explode_ss(link, node);
    } else if link.starts_with("socks://")
        || link.starts_with("https://t.me/socks")
        || link.starts_with("tg://socks")
    {
        trojan_misc::explode_socks(link, node);
    } else if link.starts_with("https://t.me/http") || link.starts_with("tg://http") {
        trojan_misc::explode_http(link, node);
    } else if link.starts_with("Netch://") {
        trojan_misc::explode_netch(link, node);
    } else if link.starts_with("trojan://") {
        trojan_misc::explode_trojan(link, node);
    } else if link.starts_with("snell://") {
        trojan_misc::explode_snell(link, node);
    } else if link.starts_with("hysteria2://") || link.starts_with("hy2://") {
        trojan_misc::explode_hysteria2(link, node);
    } else if link.starts_with("anytls://") {
        trojan_misc::explode_anytls(link, node);
    } else if is_link(link) {
        trojan_misc::explode_http_sub(link, node);
    }
    node.proxy_type != ProxyType::Unknown
}

/// Parses an entire subscription payload (SSD, Clash YAML, Surge/QuanX, Base64, or lines).
pub fn explode_sub(sub: &str, nodes: &mut Vec<Proxy>) {
    if sub.starts_with("ssd://") {
        ss_ssr::explode_ssd(sub, nodes);
        return;
    }

    if try_explode_clash(sub, nodes) {
        return;
    }

    let before_surge = nodes.len();
    surge_quanx::explode_surge(sub, nodes);
    if nodes.len() > before_surge {
        return;
    }

    let decoded = url_safe_base64_decode(sub);
    if reg_find(
        &decoded,
        r"(?:vmess|vless|snell|shadowsocks|http|trojan|anytls)\s*?=",
    ) || reg_find(
        &decoded,
        r"=\s*(?:vmess|vless|snell|ss|http|https|socks5|trojan|wireguard|anytls)\s*,",
    ) {
        let before_qx = nodes.len();
        surge_quanx::explode_surge(&decoded, nodes);
        if nodes.len() > before_qx {
            return;
        }
    }

    let before_b64 = nodes.len();
    explode_lines(&decoded, nodes);
    if nodes.len() == before_b64 && sub.contains("://") {
        explode_lines(sub, nodes);
    }
}

/// Detects JSON/config formats (SIP008, SSR, V2RayN, SSTap, Netch) or falls back to [`explode_sub`].
pub fn explode_conf_content(content: &str, nodes: &mut Vec<Proxy>) {
    if content.contains("\"version\"") {
        ss_ssr::explode_ss_conf(content, nodes);
    } else if content.contains("\"serverSubscribes\"") {
        ss_ssr::explode_ssr_conf(content, nodes);
    } else if content.contains("\"uiItem\"") || content.contains("vnext") {
        vmess::explode_vmess_conf(content, nodes);
        vless::explode_vless_conf(content, nodes);
    } else if content.contains("\"proxy_apps\"") {
        ss_ssr::explode_ss_android(content, nodes);
    } else if content.contains("\"idInUse\"") {
        ss_ssr::explode_sstap(content, nodes);
    } else if content.contains("\"local_address\"") && content.contains("\"local_port\"") {
        ss_ssr::explode_ssr_conf(content, nodes);
    } else if content.contains("\"ModeFileNameType\"") {
        trojan_misc::explode_netch_conf(content, nodes);
    } else {
        explode_sub(content, nodes);
    }
}

/// Reads a local configuration file and parses its proxy nodes.
pub fn explode_conf(filepath: &str, nodes: &mut Vec<Proxy>) -> usize {
    let content = crate::utils::file::file_get(filepath, false);
    if content.is_empty() {
        return 0;
    }
    let before = nodes.len();
    explode_conf_content(&content, nodes);
    nodes.len().saturating_sub(before)
}

/// Extracts the Clash `Proxy:`/`proxies:` section in linear time without backtracking.
fn extract_clash_proxy_block(sub: &str) -> Option<&str> {
    let mut offset = 0usize;
    let mut start: Option<usize> = None;

    for raw_line in sub.split_inclusive('\n') {
        let line_start = offset;
        offset += raw_line.len();
        let line = raw_line.trim_end_matches(&['\r', '\n'][..]);
        let trimmed = line.trim_end();

        if start.is_none() {
            if matches!(
                trimmed,
                "Proxy:" | "proxies:" | "\"Proxy\":" | "\"proxies\":"
            ) {
                start = Some(line_start);
            }
            continue;
        }

        let continues = trimmed.is_empty()
            || line.starts_with(' ')
            || line.starts_with('\t')
            || line.starts_with('-')
            || line.starts_with('#');
        if !continues {
            return start.map(|s| &sub[s..line_start]);
        }
    }

    start.map(|s| &sub[s..])
}

fn try_explode_clash(sub: &str, nodes: &mut Vec<Proxy>) -> bool {
    let has_key = sub.contains("proxies:")
        || sub.contains("Proxy:")
        || sub.contains("\"proxies\":")
        || sub.contains("\"Proxy\":");
    if !has_key {
        return false;
    }
    let before = nodes.len();
    if let Some(block) = extract_clash_proxy_block(sub) {
        clash::explode_clash(block, nodes);
        if nodes.len() > before {
            return true;
        }
    }
    clash::explode_clash(sub, nodes);
    nodes.len() > before
}

fn explode_lines(text: &str, nodes: &mut Vec<Proxy>) {
    let delim = if text.contains('\n') {
        '\n'
    } else if text.contains('\r') {
        '\r'
    } else {
        ' '
    };
    for part in text.split(delim) {
        let line = part.trim_end_matches(&['\r', '\n'][..]);
        if line.is_empty() {
            continue;
        }
        let mut node = Proxy::default();
        if explode(line, &mut node) {
            nodes.push(node);
        }
    }
}
