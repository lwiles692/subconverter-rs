//! Extended protocol formatters for Surge and Surfboard (SOCKS5, HTTP/HTTPS,
//! Trojan, Snell, WireGuard, Hysteria2, and AnyTLS).

use crate::generator::surge_nodes::{generate_peer, tribool_str, NodeFlags};
use crate::generator::ExtraSettings;
use crate::model::proxy::{
    has_snell_obfs, is_valid_snell_v6_psk, normalize_snell_v6_mode,
};
use crate::model::Proxy;
use crate::utils::ini_reader::IniReader;
use crate::utils::md5::md5_hex;
use crate::utils::network::strip_ipv6_brackets;
use crate::utils::string::join;

/// Computes the 5-character lowercase MD5 section suffix used for `[WireGuard <hash>]`.
pub(super) fn wireguard_section_id(remark: &str) -> String {
    let digest = md5_hex(remark);
    digest.get(..5).unwrap_or(&digest).to_string()
}

pub(super) fn format_socks5(node: &Proxy, flags: NodeFlags) -> String {
    let mut out = format!("socks5, {}, {}", node.hostname, node.port);
    if !node.username.is_empty() {
        out.push_str(", username=");
        out.push_str(&node.username);
    }
    if !node.password.is_empty() {
        out.push_str(", password=");
        out.push_str(&node.password);
    }
    if !flags.scv.is_undef() {
        out.push_str(", skip-cert-verify=");
        out.push_str(tribool_str(flags.scv));
    }
    out
}

pub(super) fn format_surfboard_https(node: &Proxy, flags: NodeFlags) -> String {
    let mut out = format!(
        "https, {}, {}, {}, {}",
        node.hostname, node.port, node.username, node.password
    );
    if !flags.scv.is_undef() {
        out.push_str(", skip-cert-verify=");
        out.push_str(tribool_str(flags.scv));
    }
    out
}

pub(super) fn format_http(node: &Proxy, flags: NodeFlags) -> String {
    let mut out = format!("http, {}, {}", node.hostname, node.port);
    if !node.username.is_empty() {
        out.push_str(", username=");
        out.push_str(&node.username);
    }
    if !node.password.is_empty() {
        out.push_str(", password=");
        out.push_str(&node.password);
    }
    out.push_str(if node.tls_secure {
        ", tls=true"
    } else {
        ", tls=false"
    });
    if !flags.scv.is_undef() {
        out.push_str(", skip-cert-verify=");
        out.push_str(tribool_str(flags.scv));
    }
    out
}

pub(super) fn format_trojan(node: &Proxy, surge_ver: i32, flags: NodeFlags) -> Option<String> {
    if surge_ver < 4 && surge_ver != -3 {
        return None;
    }
    // Omit C++ stray `version=` field (copy-pasted from Snell in legacy subexport.cpp).
    let mut out = format!(
        "trojan, {}, {}, password={}",
        node.hostname, node.port, node.password
    );
    let sni = if !node.host.is_empty() {
        &node.host
    } else {
        &node.sni
    };
    if !sni.is_empty() {
        out.push_str(", sni=");
        out.push_str(sni);
    }
    if !flags.scv.is_undef() {
        out.push_str(", skip-cert-verify=");
        out.push_str(tribool_str(flags.scv));
    }
    Some(out)
}

/// Maps uTLS/share-link fingerprint identifiers to Surge 6's accepted values
/// (`auto`, `apple-26`, `chromium-155`, `none`), omitting unrecognized values.
fn map_surge_client_fingerprint(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.as_str() {
        "auto" => return Some("auto"),
        "apple-26" => return Some("apple-26"),
        "chromium-155" => return Some("chromium-155"),
        "none" => return Some("none"),
        _ => {}
    }
    let stripped = trimmed.strip_prefix("hello").unwrap_or(&trimmed);
    let head = stripped.split(&['_', '-', '.'][..]).next().unwrap_or(stripped);
    let token = if head == "360" {
        head
    } else {
        head.trim_end_matches(|c: char| c.is_ascii_digit())
    };
    match token {
        "chrome" | "chromium" | "edge" | "android" | "360" | "qq" => Some("chromium-155"),
        "safari" | "ios" => Some("apple-26"),
        "firefox" | "golang" => Some("auto"),
        t if t.starts_with("random") => Some("auto"),
        _ => None,
    }
}

pub(super) fn format_vless(node: &Proxy, surge_ver: i32, flags: NodeFlags) -> Option<String> {
    let net = node.transfer_protocol.as_str();
    if surge_ver < 6 || !matches!(net, "" | "tcp" | "raw" | "ws" | "httpupgrade" | "grpc") {
        return None;
    }
    let has_reality = !node.public_key.is_empty();
    let has_tls = node.tls_secure;
    let is_raw = matches!(net, "" | "tcp" | "raw");

    if matches!(net, "ws" | "httpupgrade") && has_reality {
        return None;
    }
    if net == "grpc" && !has_tls && !has_reality {
        return None;
    }

    let flow = node.flow.trim();
    let valid_flow = if flow.is_empty() || flow.eq_ignore_ascii_case("none") {
        None
    } else if matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
        && is_raw
        && (has_tls || has_reality)
    {
        Some(flow)
    } else {
        return None;
    };

    let mut out = format!(
        "vless, {}, {}, username={}",
        node.hostname, node.port, node.user_id
    );
    if let Some(f) = valid_flow {
        out.push_str(", flow=");
        out.push_str(f);
    }
    if has_reality {
        out.push_str(", reality-public-key=");
        out.push_str(&node.public_key);
        if !node.short_id.is_empty() {
            out.push_str(", reality-short-id=");
            out.push_str(&node.short_id);
        }
    } else if has_tls {
        out.push_str(", tls=true");
    }
    if has_tls || has_reality {
        if !node.server_name.is_empty() {
            out.push_str(", sni=");
            out.push_str(&node.server_name);
        }
        if let Some(fp) = map_surge_client_fingerprint(&node.fingerprint) {
            out.push_str(", client-fingerprint=");
            out.push_str(fp);
        }
    }
    match net {
        "ws" | "httpupgrade" => {
            out.push_str(", ws=true");
            if net == "httpupgrade" {
                out.push_str(", ws-http-upgrade=true");
            }
            if !node.path.is_empty() {
                out.push_str(", ws-path=");
                out.push_str(&node.path);
            }
            if !node.host.is_empty() {
                out.push_str(", ws-headers=Host:");
                out.push_str(&node.host);
            }
        }
        "grpc" => {
            out.push_str(", grpc=true");
            if !node.path.is_empty() {
                out.push_str(", grpc-service-name=");
                out.push_str(&node.path);
            }
        }
        _ => {}
    }
    if has_tls && !has_reality && !flags.scv.is_undef() {
        out.push_str(", skip-cert-verify=");
        out.push_str(tribool_str(flags.scv));
    }
    Some(out)
}

fn format_surge_psk(psk: &str) -> String {
    let needs_quotes = psk.contains([',', '"'])
        || psk.starts_with(char::is_whitespace)
        || psk.ends_with(char::is_whitespace);
    if !needs_quotes {
        return psk.to_string();
    }
    let mut out = String::with_capacity(psk.len() + 2);
    out.push('"');
    for ch in psk.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(super) fn format_snell(node: &Proxy, surge_ver: i32) -> Option<String> {
    if node.snell_version > 6 {
        return None;
    }
    let mut out = format!(
        "snell, {}, {}, psk={}",
        strip_ipv6_brackets(&node.hostname),
        node.port,
        format_surge_psk(&node.password)
    );
    if node.snell_version == 6 {
        if !is_valid_snell_v6_psk(&node.password) || has_snell_obfs(node) {
            return None;
        }
        let v6_mode = normalize_snell_v6_mode(&node.snell_mode).ok()?;
        out.push_str(", version=6");
        if let Some(mode) = v6_mode {
            out.push_str(", mode=");
            out.push_str(mode);
        }
        if surge_ver != -3 && !node.snell_reuse.is_undef() {
            out.push_str(", reuse=");
            out.push_str(tribool_str(node.snell_reuse));
        }
        return Some(out);
    }
    let obfs = node.obfs.trim();
    if !obfs.is_empty()
        && !obfs.eq_ignore_ascii_case("none")
        && !obfs.eq_ignore_ascii_case("off")
    {
        out.push_str(", obfs=");
        out.push_str(obfs);
        if !node.host.is_empty() {
            out.push_str(", obfs-host=");
            out.push_str(&node.host);
        }
        if !node.obfs_uri.is_empty() {
            out.push_str(", obfs-uri=");
            out.push_str(&node.obfs_uri);
        }
    }
    if node.snell_version != 0 {
        out.push_str(", version=");
        out.push_str(&node.snell_version.to_string());
    }
    if surge_ver != -3 && !node.snell_reuse.is_undef() {
        out.push_str(", reuse=");
        out.push_str(tribool_str(node.snell_reuse));
    }
    Some(out)
}

pub(super) fn format_wireguard(
    node: &Proxy,
    surge_ver: i32,
    ext: &ExtraSettings,
    ini: &mut IniReader,
) -> Option<String> {
    if surge_ver < 4 && surge_ver != -3 {
        return None;
    }
    let section = wireguard_section_id(&node.remark);
    if !ext.nodelist {
        let real_section = format!("WireGuard {section}");
        ini.set(&real_section, "private-key", &node.private_key);
        ini.set(&real_section, "self-ip", &node.self_ip);
        if !node.self_ipv6.is_empty() {
            ini.set(&real_section, "self-ip-v6", &node.self_ipv6);
        }
        if !node.dns_servers.is_empty() {
            ini.set(&real_section, "dns-server", &join(&node.dns_servers, ","));
        }
        if node.mtu > 0 {
            ini.set(&real_section, "mtu", &node.mtu.to_string());
        }
        ini.set(&real_section, "peer", &format!("({})", generate_peer(node, false)));
    }
    let mut out = format!("wireguard, section-name={section}");
    if !node.test_url.is_empty() {
        out.push_str(", test-url=");
        out.push_str(&node.test_url);
    }
    Some(out)
}

pub(super) fn format_hysteria2(node: &Proxy, surge_ver: i32, flags: NodeFlags) -> Option<String> {
    if surge_ver < 4 {
        return None;
    }
    let mut out = format!(
        "hysteria, {}, {}, password={}",
        node.hostname, node.port, node.password
    );
    if node.down_speed > 0 {
        out.push_str(", download-bandwidth=");
        out.push_str(&node.down_speed.to_string());
    }
    if !flags.scv.is_undef() {
        out.push_str(",skip-cert-verify=");
        out.push_str(tribool_str(flags.scv));
    }
    if !node.fingerprint.is_empty() {
        out.push_str(",server-cert-fingerprint-sha256=");
        out.push_str(&node.fingerprint);
    }
    if !node.sni.is_empty() {
        out.push_str(",sni=");
        out.push_str(&node.sni);
    }
    Some(out)
}

pub(super) fn format_anytls(node: &Proxy, surge_ver: i32) -> Option<String> {
    if surge_ver < 4 && surge_ver != -3 {
        return None;
    }
    let mut out = format!(
        "anytls, {}, {}, password={}",
        node.hostname, node.port, node.password
    );
    if !node.sni.is_empty() {
        out.push_str(",sni=");
        out.push_str(&node.sni);
    }
    Some(out)
}
