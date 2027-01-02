//! Strongly typed [`Proxy`] and [`ProxyType`] mirroring `src/parser/config/proxy.h`.
//!
//! Fixes C++ UB where `UpSpeed`, `DownSpeed`, `RecvWindowConn`, `RecvWindow`,
//! and `HopInterval` lacked default initializers and leaked stack garbage.

use serde::{Deserialize, Serialize};

use crate::utils::TriBool;

/// Default group constants matching C++ `*_DEFAULT_GROUP` macros.
pub const SS_DEFAULT_GROUP: &str = "SSProvider";
pub const SSR_DEFAULT_GROUP: &str = "SSRProvider";
pub const V2RAY_DEFAULT_GROUP: &str = "V2RayProvider";
pub const SOCKS_DEFAULT_GROUP: &str = "SocksProvider";
pub const HTTP_DEFAULT_GROUP: &str = "HTTPProvider";
pub const TROJAN_DEFAULT_GROUP: &str = "TrojanProvider";
pub const SNELL_DEFAULT_GROUP: &str = "SnellProvider";
pub const WG_DEFAULT_GROUP: &str = "WireGuardProvider";
pub const HYSTERIA_DEFAULT_GROUP: &str = "HysteriaProvider";
pub const HYSTERIA2_DEFAULT_GROUP: &str = "Hysteria2Provider";
pub const ANYTLS_DEFAULT_GROUP: &str = "AnyTLSProvider";

/// Supported proxy protocol variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ProxyType {
    /// Unrecognized or placeholder (`nullnode`) entry.
    #[default]
    Unknown,
    Shadowsocks,
    ShadowsocksR,
    VMess,
    VLESS,
    Trojan,
    Snell,
    HTTP,
    HTTPS,
    SOCKS5,
    WireGuard,
    Hysteria,
    Hysteria2,
    AnyTLS,
}

impl ProxyType {
    /// Returns the short display name matching C++ `getProxyTypeName()`.
    ///
    /// # Example
    ///
    /// ```
    /// use subconverter_rs::model::ProxyType;
    ///
    /// assert_eq!(ProxyType::Shadowsocks.as_name(), "SS");
    /// assert_eq!(ProxyType::AnyTLS.as_name(), "AnyTLS");
    /// ```
    pub fn as_name(self) -> &'static str {
        match self {
            Self::Shadowsocks => "SS",
            Self::ShadowsocksR => "SSR",
            Self::VMess => "VMess",
            Self::VLESS => "VLESS",
            Self::Trojan => "Trojan",
            Self::Snell => "Snell",
            Self::HTTP => "HTTP",
            Self::HTTPS => "HTTPS",
            Self::SOCKS5 => "SOCKS5",
            Self::WireGuard => "WireGuard",
            Self::Hysteria => "Hysteria",
            Self::Hysteria2 => "Hysteria2",
            Self::AnyTLS => "AnyTLS",
            Self::Unknown => "Unknown",
        }
    }

    /// Returns the uppercase matcher name used by `!!TYPE=...` (including `AnyTLS`).
    pub fn as_matcher_name(self) -> Option<&'static str> {
        match self {
            Self::Shadowsocks => Some("SS"),
            Self::ShadowsocksR => Some("SSR"),
            Self::VMess => Some("VMESS"),
            Self::VLESS => Some("VLESS"),
            Self::Trojan => Some("TROJAN"),
            Self::Snell => Some("SNELL"),
            Self::HTTP => Some("HTTP"),
            Self::HTTPS => Some("HTTPS"),
            Self::SOCKS5 => Some("SOCKS5"),
            Self::WireGuard => Some("WIREGUARD"),
            Self::Hysteria => Some("HYSTERIA"),
            Self::Hysteria2 => Some("HYSTERIA2"),
            Self::AnyTLS => Some("ANYTLS"),
            Self::Unknown => None,
        }
    }
}

/// Complete normalized proxy node definition with every field initialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proxy {
    pub proxy_type: ProxyType,
    pub id: u32,
    pub group_id: i32,
    pub group: String,
    pub remark: String,
    pub hostname: String,
    pub port: u16,

    pub username: String,
    pub password: String,
    pub encrypt_method: String,
    pub plugin: String,
    pub plugin_option: String,
    pub protocol: String,
    pub protocol_param: String,
    pub obfs: String,
    pub obfs_param: String,
    pub user_id: String,
    pub alter_id: u16,
    pub transfer_protocol: String,
    pub fake_type: String,
    pub tls_secure: bool,

    pub host: String,
    pub path: String,
    pub edge: String,

    pub quic_secure: String,
    pub quic_secret: String,

    pub flow: String,
    pub short_id: String,

    pub udp: TriBool,
    pub tcp_fast_open: TriBool,
    pub allow_insecure: TriBool,
    pub tls13: TriBool,

    pub underlying_proxy: String,

    pub snell_version: u16,
    pub snell_reuse: TriBool,
    pub snell_mode: String,
    pub snell_userkey: String,
    pub obfs_uri: String,
    pub server_name: String,

    pub self_ip: String,
    pub self_ipv6: String,
    pub public_key: String,
    pub private_key: String,
    pub pre_shared_key: String,
    pub dns_servers: Vec<String>,
    pub mtu: u16,
    pub allowed_ips: String,
    pub keep_alive: u16,
    pub test_url: String,
    pub client_id: String,

    pub ports: String,
    pub up: String,
    pub up_speed: u32,
    pub down: String,
    pub down_speed: u32,
    pub auth_str: String,
    pub sni: String,
    pub fingerprint: String,
    pub ca: String,
    pub ca_str: String,
    pub recv_window_conn: u32,
    pub recv_window: u32,
    pub disable_mtu_discovery: TriBool,
    pub hop_interval: u32,
    pub alpn: Vec<String>,

    pub cwnd: u32,
}

impl Default for Proxy {
    fn default() -> Self {
        Self {
            proxy_type: ProxyType::Unknown,
            id: 0,
            group_id: 0,
            group: String::new(),
            remark: String::new(),
            hostname: String::new(),
            port: 0,
            username: String::new(),
            password: String::new(),
            encrypt_method: String::new(),
            plugin: String::new(),
            plugin_option: String::new(),
            protocol: String::new(),
            protocol_param: String::new(),
            obfs: String::new(),
            obfs_param: String::new(),
            user_id: String::new(),
            alter_id: 0,
            transfer_protocol: String::new(),
            fake_type: String::new(),
            tls_secure: false,
            host: String::new(),
            path: String::new(),
            edge: String::new(),
            quic_secure: String::new(),
            quic_secret: String::new(),
            flow: String::new(),
            short_id: String::new(),
            udp: TriBool::Undef,
            tcp_fast_open: TriBool::Undef,
            allow_insecure: TriBool::Undef,
            tls13: TriBool::Undef,
            underlying_proxy: String::new(),
            snell_version: 0,
            snell_reuse: TriBool::Undef,
            snell_mode: String::new(),
            snell_userkey: String::new(),
            obfs_uri: String::new(),
            server_name: String::new(),
            self_ip: String::new(),
            self_ipv6: String::new(),
            public_key: String::new(),
            private_key: String::new(),
            pre_shared_key: String::new(),
            dns_servers: Vec::new(),
            mtu: 0,
            allowed_ips: "0.0.0.0/0, ::/0".to_string(),
            keep_alive: 0,
            test_url: String::new(),
            client_id: String::new(),
            ports: String::new(),
            up: String::new(),
            up_speed: 0,
            down: String::new(),
            down_speed: 0,
            auth_str: String::new(),
            sni: String::new(),
            fingerprint: String::new(),
            ca: String::new(),
            ca_str: String::new(),
            recv_window_conn: 0,
            recv_window: 0,
            disable_mtu_discovery: TriBool::Undef,
            hop_interval: 0,
            alpn: Vec::new(),
            cwnd: 0,
        }
    }
}

/// Supported Shadowsocks cipher suite names shared across parsers/exporters.
pub const SS_CIPHERS: &[&str] = &[
    "rc4-md5",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "camellia-128-cfb",
    "camellia-192-cfb",
    "camellia-256-cfb",
    "bf-cfb",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

/// Returns `true` if `cipher` is a standard Shadowsocks cipher.
pub fn is_ss_cipher(cipher: &str) -> bool {
    SS_CIPHERS.contains(&cipher)
}

/// Parses a Snell `version` string.
///
/// Returns `Some(default_if_empty)` when blank, `Some(v)` for a positive integer,
/// and `None` for explicit zero, non-numeric, or overflowing values so parsers
/// can drop the node instead of silently falling back to version 1.
///
/// # Example
///
/// ```
/// use subconverter_rs::model::proxy::parse_snell_version;
///
/// assert_eq!(parse_snell_version("", 4), Some(4));
/// assert_eq!(parse_snell_version(" 6 ", 0), Some(6));
/// assert_eq!(parse_snell_version("abc", 0), None);
/// assert_eq!(parse_snell_version("0", 0), None);
/// ```
pub fn parse_snell_version(raw: &str, default_if_empty: u16) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(default_if_empty);
    }
    trimmed.parse::<u16>().ok().filter(|&v| v > 0)
}

/// Supported Snell v6 transport shaping modes.
pub const SNELL_V6_MODES: &[&str] = &["default", "unshaped", "unsafe-raw"];

/// Normalizes a Snell v6 `mode` value case-insensitively.
///
/// Returns `Ok(None)` when `raw` is blank, `Ok(Some(canonical))` for one of
/// [`SNELL_V6_MODES`], and `Err(&'static str)` for unrecognized explicit values.
///
/// # Example
///
/// ```
/// use subconverter_rs::model::proxy::normalize_snell_v6_mode;
///
/// assert_eq!(normalize_snell_v6_mode(""), Ok(None));
/// assert_eq!(normalize_snell_v6_mode(" UNSHAPED "), Ok(Some("unshaped")));
/// assert!(normalize_snell_v6_mode("fast").is_err());
/// ```
pub fn normalize_snell_v6_mode(raw: &str) -> Result<Option<&'static str>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.eq_ignore_ascii_case("default") {
        Ok(Some("default"))
    } else if trimmed.eq_ignore_ascii_case("unshaped") {
        Ok(Some("unshaped"))
    } else if trimmed.eq_ignore_ascii_case("unsafe-raw") {
        Ok(Some("unsafe-raw"))
    } else {
        Err("unsupported Snell v6 mode")
    }
}

/// Returns `true` if `psk` meets Snell v6 requirements (12–255 UTF-8 bytes, single-line).
pub fn is_valid_snell_v6_psk(psk: &str) -> bool {
    (12..=255).contains(&psk.len()) && !psk.contains(['\r', '\n'])
}

/// Returns `true` if `userkey` fits in Snell's 1-byte ClientID length (<= 255 UTF-8 bytes, single-line).
pub fn is_valid_snell_userkey(userkey: &str) -> bool {
    userkey.len() <= 255 && !userkey.contains(['\r', '\n'])
}

/// Returns `true` if `node` configures legacy Snell obfuscation fields.
///
/// Explicit disabled sentinels (`none` / `off`) on `obfs` return `false`.
/// Any other `obfs` value — including mihomo's v6-only `shadow-tls` / `restls` /
/// `jls` — counts as obfs, so v6 exporters skip the node: the model cannot carry
/// those plugins' password / version / ALPN fields, and Surge / sing-box reject v6 obfs.
pub fn has_snell_obfs(node: &Proxy) -> bool {
    let obfs = node.obfs.trim();
    if obfs.eq_ignore_ascii_case("none") || obfs.eq_ignore_ascii_case("off") {
        return false;
    }
    !obfs.is_empty() || !node.host.trim().is_empty() || !node.obfs_uri.trim().is_empty()
}
