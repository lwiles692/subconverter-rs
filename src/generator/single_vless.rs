//! Single-link VLESS URI serializer mirroring C++ `vlessLinkConstruct()`.

use crate::model::Proxy;
use crate::utils::network::wrap_ipv6_brackets;
use crate::utils::urlencode::url_encode;
use crate::utils::TriBool;

/// Formats a [`ProxyType::VLESS`](crate::model::ProxyType::VLESS) node as a `vless://` URI.
///
/// Mirrors C++ `vlessLinkConstruct()` parameter order, IPv6 bracket wrapping,
/// and `allowInsecure` override semantics (`ext_scv` takes precedence over
/// `node.allow_insecure`).
pub(crate) fn format_single_vless(node: &Proxy, ext_scv: TriBool) -> String {
    let server = wrap_ipv6_brackets(&node.hostname);
    let mut url = format!("vless://{}@{server}:{}", node.user_id, node.port);
    let mut params = Vec::new();

    if !node.transfer_protocol.is_empty() && node.transfer_protocol != "tcp" {
        params.push(format!("type={}", url_encode(&node.transfer_protocol)));
    }

    let security = if node.tls_secure {
        if node.public_key.is_empty() {
            "tls"
        } else {
            "reality"
        }
    } else {
        "none"
    };
    if security != "none" {
        params.push(format!("security={security}"));
    }

    let mut scv = ext_scv;
    scv.define(node.allow_insecure);
    if !scv.is_undef() {
        params.push(format!("allowInsecure={}", if scv.get(false) { "1" } else { "0" }));
    }

    if !node.flow.is_empty() {
        params.push(format!("flow={}", url_encode(&node.flow)));
    }

    if security != "none" {
        if !node.server_name.is_empty() {
            params.push(format!("sni={}", url_encode(&node.server_name)));
        }
        if !node.fingerprint.is_empty() {
            params.push(format!("fp={}", url_encode(&node.fingerprint)));
        }
    }

    if !node.public_key.is_empty() {
        params.push(format!("pbk={}", url_encode(&node.public_key)));
    }
    if !node.short_id.is_empty() {
        params.push(format!("sid={}", url_encode(&node.short_id)));
    }

    match node.transfer_protocol.as_str() {
        "ws" | "httpupgrade" | "http" | "h2" => {
            if !node.path.is_empty() {
                params.push(format!("path={}", url_encode(&node.path)));
            }
            if !node.host.is_empty() {
                params.push(format!("host={}", url_encode(&node.host)));
            }
        }
        "grpc" => {
            if !node.path.is_empty() {
                params.push(format!("serviceName={}", url_encode(&node.path)));
            }
        }
        "kcp" => {
            if !node.fake_type.is_empty() && node.fake_type != "none" {
                params.push(format!("headerType={}", url_encode(&node.fake_type)));
            }
        }
        "quic" => {
            if !node.fake_type.is_empty() && node.fake_type != "none" {
                params.push(format!("headerType={}", url_encode(&node.fake_type)));
            }
            if !node.quic_secure.is_empty() {
                params.push(format!("quicSecurity={}", url_encode(&node.quic_secure)));
            }
            if !node.quic_secret.is_empty() {
                params.push(format!("key={}", url_encode(&node.quic_secret)));
            }
        }
        _ => {}
    }

    if !params.is_empty() {
        url.push('?');
        url.push_str(&params.join("&"));
    }
    if !node.remark.is_empty() {
        url.push('#');
        url.push_str(&url_encode(&node.remark));
    }
    url
}
