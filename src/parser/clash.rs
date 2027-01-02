//! Clash / ClashR YAML proxy parser mirroring `explodeClash()`.
//!
//! Parses both modern `proxies:` and legacy `Proxy:` YAML sequences using
//! `yaml_rust2`. Every node is built from a fresh [`Proxy::default()`],
//! eliminating C++ cross-iteration leakage of `pluginopts`, `path`/`host`/`edge`,
//! and Snell `psk`.

mod modern;
mod protocols;

use yaml_rust2::{Yaml, YamlLoader};

use crate::model::Proxy;
use crate::utils::string::{to_u16, to_u32};
use crate::utils::TriBool;

/// Parses a Clash or ClashR YAML configuration string and appends recognized
/// proxy nodes to `nodes`.
///
/// Supports `ss`, `ssr`, `vmess`, `trojan`, `snell`, `http` (HTTP/HTTPS),
/// `socks5`, `wireguard`, `hysteria`, `hysteria2`, and `anytls` entries under
/// either `proxies` or the legacy `Proxy` sequence key. Invalid YAML or nodes
/// with missing/zero ports are silently skipped.
///
/// # Example
///
/// ```
/// use subconverter_rs::model::{Proxy, ProxyType};
/// use subconverter_rs::parser::clash::explode_clash;
///
/// let yaml = r#"
/// proxies:
///   - name: "HK SS"
///     type: ss
///     server: hk.example.com
///     port: 8388
///     cipher: AEAD_CHACHA20_POLY1305
///     password: "secret"
///     udp: true
/// "#;
/// let mut nodes: Vec<Proxy> = Vec::new();
/// explode_clash(yaml, &mut nodes);
/// assert_eq!(nodes.len(), 1);
/// assert_eq!(nodes[0].proxy_type, ProxyType::Shadowsocks);
/// assert_eq!(nodes[0].encrypt_method, "chacha20-ietf-poly1305");
/// assert!(nodes[0].udp.is_true());
/// ```
pub fn explode_clash(content: &str, nodes: &mut Vec<Proxy>) {
    let Ok(docs) = YamlLoader::load_from_str(content) else {
        return;
    };
    let Some(doc) = docs.first() else {
        return;
    };
    let Some(list) = yaml_get(doc, "proxies")
        .as_vec()
        .or_else(|| yaml_get(doc, "Proxy").as_vec())
    else {
        return;
    };

    for entry in list {
        if let Some(mut node) = parse_proxy_entry(entry) {
            node.id = nodes.len() as u32;
            nodes.push(node);
        }
    }
}

/// Converts a single YAML proxy mapping into a [`Proxy`], returning `None` for
/// unsupported proxy types or missing/zero ports.
fn parse_proxy_entry(entry: &Yaml) -> Option<Proxy> {
    let port = yaml_u16(yaml_get(entry, "port"));
    if port == 0 {
        return None;
    }

    let mut node = Proxy {
        remark: yaml_str(yaml_get(entry, "name")),
        hostname: yaml_str(yaml_get(entry, "server")),
        port,
        underlying_proxy: yaml_str(yaml_get(entry, "underlying-proxy")),
        ..Proxy::default()
    };

    let udp = yaml_tribool(yaml_get(entry, "udp"));
    let mut tfo = yaml_tribool(yaml_get(entry, "fast-open"));
    tfo.define(yaml_tribool(yaml_get(entry, "tfo")));
    let scv = yaml_tribool(yaml_get(entry, "skip-cert-verify"));

    match yaml_str(yaml_get(entry, "type")).as_str() {
        "ss" => protocols::apply_ss(entry, &mut node, udp, tfo, scv),
        "ssr" => protocols::apply_ssr(entry, &mut node, udp, tfo, scv),
        "vmess" => protocols::apply_vmess(entry, &mut node, udp, tfo, scv),
        "vless" => modern::apply_vless(entry, &mut node, udp, tfo, scv),
        "trojan" => protocols::apply_trojan(entry, &mut node, udp, tfo, scv),
        "snell" => {
            if !protocols::apply_snell(entry, &mut node, udp, tfo, scv) {
                return None;
            }
        }
        "http" => protocols::apply_http(entry, &mut node, tfo, scv),
        "socks5" => protocols::apply_socks5(entry, &mut node, udp, tfo, scv),
        "wireguard" => modern::apply_wireguard(entry, &mut node, udp),
        "hysteria" => modern::apply_hysteria(entry, &mut node, tfo, scv),
        "hysteria2" => modern::apply_hysteria2(entry, &mut node, tfo, scv),
        "anytls" => modern::apply_anytls(entry, &mut node, udp, tfo, scv),
        _ => return None,
    }
    Some(node)
}

/// Zero-allocation string-key lookup on a `yaml_rust2::Yaml::Hash`.
pub(super) fn yaml_get<'a>(node: &'a Yaml, key: &str) -> &'a Yaml {
    if let Yaml::Hash(map) = node {
        for (k, v) in map {
            if k.as_str() == Some(key) {
                return v;
            }
        }
    }
    &Yaml::BadValue
}

pub(super) fn yaml_defined(node: &Yaml) -> bool {
    !matches!(node, Yaml::BadValue | Yaml::Null)
}

pub(super) fn yaml_str(node: &Yaml) -> String {
    match node {
        Yaml::String(s) => s.clone(),
        Yaml::Integer(i) => i.to_string(),
        Yaml::Real(r) => r.clone(),
        Yaml::Boolean(b) => if *b { "true" } else { "false" }.to_string(),
        _ => String::new(),
    }
}

pub(super) fn yaml_first_str(node: &Yaml) -> String {
    node.as_vec()
        .and_then(|arr| arr.first())
        .map(yaml_str)
        .unwrap_or_default()
}

pub(super) fn yaml_str_or_first(node: &Yaml) -> String {
    if node.is_array() {
        yaml_first_str(node)
    } else {
        yaml_str(node)
    }
}

pub(super) fn yaml_bool(node: &Yaml) -> bool {
    match node {
        Yaml::Boolean(b) => *b,
        Yaml::Integer(i) => *i != 0,
        Yaml::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"),
        _ => false,
    }
}

pub(super) fn yaml_tribool(node: &Yaml) -> TriBool {
    match node {
        Yaml::Boolean(b) => TriBool::from_bool(*b),
        Yaml::Integer(i) => TriBool::parse(&i.to_string()),
        Yaml::String(s) => TriBool::parse_icase(s),
        _ => TriBool::Undef,
    }
}

pub(super) fn yaml_u16(node: &Yaml) -> u16 {
    match node {
        Yaml::Integer(i) => u16::try_from(*i).unwrap_or(0),
        Yaml::String(s) => to_u16(s, 0),
        _ => 0,
    }
}

pub(super) fn yaml_u32(node: &Yaml) -> u32 {
    match node {
        Yaml::Integer(i) => u32::try_from(*i).unwrap_or(0),
        Yaml::String(s) => to_u32(s, 0),
        _ => 0,
    }
}

pub(super) fn yaml_str_vec(node: &Yaml) -> Vec<String> {
    if let Some(arr) = node.as_vec() {
        return arr
            .iter()
            .map(yaml_str)
            .filter(|s| !s.is_empty())
            .collect();
    }
    let single = yaml_str(node);
    if single.is_empty() {
        Vec::new()
    } else {
        vec![single]
    }
}

pub(super) fn yaml_alpn(node: &Yaml) -> Vec<String> {
    let val = if node.is_array() {
        yaml_first_str(node)
    } else {
        yaml_str(node)
    };
    if val.is_empty() {
        Vec::new()
    } else {
        vec![val]
    }
}

/// Normalizes Hysteria/Hysteria2 bandwidth fields (`up`/`up-speed` or `down`/`down-speed`).
///
/// If the raw string ends with `"bps"` (length > 4), it is stored verbatim.
/// Otherwise a leading positive integer is interpreted as Mbps, populating
/// both `speed_out` and `"{n} Mbps"`. When `parse_bps_speed` is `true`
/// (Hysteria2), `speed_out` is also parsed from leading digits of `"*bps"` strings.
pub(super) fn apply_hy_bandwidth(
    text_out: &mut String,
    speed_out: &mut u32,
    raw_node: &Yaml,
    speed_node: &Yaml,
    parse_bps_speed: bool,
) {
    let raw = yaml_str(raw_node);
    if !raw.is_empty() {
        if raw.len() > 4 && raw.ends_with("bps") {
            *text_out = raw.clone();
            if parse_bps_speed || raw.ends_with("Mbps") {
                *speed_out = leading_u32(&raw);
            }
        } else {
            let mbps = leading_u32(&raw);
            if mbps > 0 {
                *speed_out = mbps;
                *text_out = format!("{mbps} Mbps");
            }
        }
    }
    let explicit_speed = yaml_str(speed_node);
    if !explicit_speed.is_empty() {
        *speed_out = leading_u32(&explicit_speed);
    }
}

fn leading_u32(s: &str) -> u32 {
    let digits: String = s
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse::<u32>().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProxyType;

    #[test]
    fn parses_all_fixture_types() {
        let yaml = include_str!("../../tests/fixtures/sub_clash.yaml");
        let mut nodes = Vec::new();
        explode_clash(yaml, &mut nodes);
        assert_eq!(nodes.len(), 13);
        assert_eq!(nodes[0].proxy_type, ProxyType::Shadowsocks);
        assert_eq!(nodes[1].plugin, "obfs-local");
        assert_eq!(nodes[1].plugin_option, "obfs=tls;obfs-host=www.bing.com");
        assert_eq!(nodes[2].proxy_type, ProxyType::ShadowsocksR);
        assert_eq!(nodes[3].path, "/ws");
        assert_eq!(nodes[3].host, "cdn.example.com");
        assert_eq!(nodes[4].host, "tj1.example.com");
        assert_eq!(nodes[5].snell_version, 3);
        assert_eq!(nodes[6].proxy_type, ProxyType::HTTP);
        assert_eq!(nodes[7].proxy_type, ProxyType::HTTPS);
        assert_eq!(nodes[8].proxy_type, ProxyType::SOCKS5);
        assert!(nodes[8].udp.is_true());
        assert_eq!(nodes[9].mtu, 1420);
        assert_eq!(nodes[10].up, "100 Mbps");
        assert_eq!(nodes[10].up_speed, 100);
        assert_eq!(nodes[11].up, "50 Mbps");
        assert_eq!(nodes[11].up_speed, 50);
        assert_eq!(nodes[11].down_speed, 150);
        assert_eq!(nodes[12].proxy_type, ProxyType::AnyTLS);
    }

    #[test]
    fn prevents_cross_iteration_leakage_and_dup_mux() {
        let yaml = r#"
Proxy:
  - name: "v2"
    type: ss
    server: a.example.com
    port: 8388
    cipher: AEAD_AES_128_GCM
    password: pw
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      host: ws.example.com
      path: /v2
      tls: true
      mux: true
  - name: "plain"
    type: ss
    server: b.example.com
    port: 8389
    cipher: aes-256-gcm
    password: pw2
  - name: "snell-no-psk"
    type: snell
    server: c.example.com
    port: 9000
"#;
        let mut nodes = Vec::new();
        explode_clash(yaml, &mut nodes);
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0].encrypt_method, "aes-128-gcm");
        assert_eq!(nodes[0].plugin_option.matches("mux=").count(), 1);
        assert!(nodes[1].plugin.is_empty());
        assert!(nodes[1].plugin_option.is_empty());
        assert!(nodes[2].password.is_empty());
    }

    #[test]
    fn handles_legacy_vmess_and_ssr_aliases() {
        let yaml = r#"
proxies:
  - name: "ssr-alias"
    type: ssr
    server: s.example.com
    port: 443
    cipher: dummy
    password: p
    protocol: origin
    protocolparam: "1:a"
    obfs: plain
    obfsparam: host.com
  - name: "vm-legacy"
    type: vmess
    server: v.example.com
    port: 443
    uuid: u1
    network: ws
    ws-path: /old
    ws-headers:
      Host: h.example.com
      Edge: e.example.com
"#;
        let mut nodes = Vec::new();
        explode_clash(yaml, &mut nodes);
        assert_eq!(nodes[0].encrypt_method, "none");
        assert_eq!(nodes[0].protocol_param, "1:a");
        assert_eq!(nodes[0].obfs_param, "host.com");
        assert_eq!(nodes[1].path, "/old");
        assert_eq!(nodes[1].host, "h.example.com");
        assert_eq!(nodes[1].edge, "e.example.com");
    }
}
