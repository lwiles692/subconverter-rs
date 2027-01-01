//! VLESS URI (`vless://...`) and Xray/V2Ray multi-outbound JSON parsers.

use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::model::proxy::V2RAY_DEFAULT_GROUP;
use crate::model::Proxy;
use crate::parser::uri_common::{
    init_vless, json_map_icase, json_map_str, json_str, non_empty_or, NodeFlags, VlessSpec,
};
use crate::parser::uri_vmess_conf::get_tcp_header_value;
use crate::utils::string::to_u16;
use crate::utils::urlencode::url_decode;
use crate::utils::TriBool;

/// Parses a `vless://uuid@server:port?params#remark` URI into `node`.
///
/// Mirrors C++ `explodeVless()` including IPv6 bracket stripping, trailing
/// slash cleanup, strict numeric port validation (`1..=65535`), and
/// `allowInsecure`/`insecure` fallback handling.
pub fn explode_vless(link: &str, node: &mut Proxy) {
    let Some(mut url) = link.strip_prefix("vless://") else {
        return;
    };

    let remarks = if let Some(pos) = url.find('#') {
        let frag = url_decode(&url[pos + 1..]);
        url = &url[..pos];
        frag
    } else {
        String::new()
    };

    let query_string = if let Some(pos) = url.find('?') {
        let qs = &url[pos + 1..];
        url = &url[..pos];
        qs
    } else {
        ""
    };

    let Some((id, raw_server_port)) = url.split_once('@') else {
        return;
    };
    let server_port = raw_server_port.trim().trim_end_matches('/');
    let Some((add, port_str)) = parse_vless_authority(server_port) else {
        return;
    };
    let port = to_u16(port_str, 0);
    if port == 0 {
        return;
    }

    let params = parse_params(query_string);
    let get = |k: &str| params.get(k).map(String::as_str);

    let net = get("type").unwrap_or("tcp");
    let security = get("security").unwrap_or("none");
    let flow = get("flow").unwrap_or("");
    let sni = get("sni").unwrap_or("");
    let fp = get("fp").unwrap_or("");
    let pbk = get("pbk").unwrap_or("");
    let sid = get("sid").unwrap_or("");
    let scv = get("allowInsecure")
        .or_else(|| get("insecure"))
        .map(TriBool::parse)
        .unwrap_or(TriBool::Undef);

    let (fake_type, host, path) = match net {
        "ws" | "httpupgrade" | "http" | "h2" => {
            ("", get("host").unwrap_or(""), get("path").unwrap_or("/"))
        }
        "grpc" => ("", "", get("serviceName").unwrap_or("")),
        "kcp" => (get("headerType").unwrap_or("none"), "", ""),
        "quic" => (
            get("headerType").unwrap_or("none"),
            get("quicSecurity").unwrap_or("none"),
            get("key").unwrap_or(""),
        ),
        _ => ("", "", ""),
    };

    let final_remark = non_empty_or(remarks, &format!("{add}:{port}"));
    init_vless(
        node,
        VlessSpec {
            group: V2RAY_DEFAULT_GROUP,
            remark: &final_remark,
            add,
            port,
            id,
            flow,
            net,
            fake_type,
            path,
            host,
            security,
            sni,
            fp,
            pbk,
            sid,
            flags: NodeFlags {
                scv,
                ..NodeFlags::default()
            },
        },
    );
}

/// Parses all `"protocol": "vless"` entries from a V2Ray/Xray JSON `outbounds` array.
pub fn explode_vless_conf(content: &str, nodes: &mut Vec<Proxy>) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    let Some(Value::Array(outbounds)) = root.get("outbounds") else {
        return;
    };

    for ob in outbounds {
        if json_str(ob, "protocol") != "vless" {
            continue;
        }
        if let Some(mut node) = parse_vless_outbound(ob) {
            node.id = nodes.len() as u32;
            nodes.push(node);
        }
    }
}

fn parse_vless_authority(server_port: &str) -> Option<(&str, &str)> {
    let (add, port_str) = if let Some(rest) = server_port.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        (inside.trim(), port.trim())
    } else {
        let (h, p) = server_port.rsplit_once(':')?;
        (h.trim(), p.trim())
    };
    if add.is_empty() || port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((add, port_str))
}

fn parse_params(query_string: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    if query_string.is_empty() {
        return params;
    }
    for pair in query_string.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            params.insert(url_decode(k), url_decode(v));
        }
    }
    params
}

fn parse_vless_outbound(ob: &Value) -> Option<Proxy> {
    let vnext = ob
        .get("settings")
        .and_then(Value::as_object)
        .and_then(|s| s.get("vnext"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .filter(|v| v.is_object())?;

    let add = json_str(vnext, "address")
        .trim_matches(&['[', ']'][..])
        .to_string();
    let port = to_u16(&json_str(vnext, "port"), 0);
    if add.is_empty() || port == 0 {
        return None;
    }

    let user = vnext
        .get("users")
        .and_then(Value::as_array)
        .and_then(|a| a.first());
    let id = user.map(|u| json_str(u, "id")).unwrap_or_default();
    let flow = user.map(|u| json_str(u, "flow")).unwrap_or_default();

    let st = ob
        .as_object()
        .and_then(|o| json_map_icase(o, "streamSettings"))
        .and_then(Value::as_object)
        .map(read_vless_stream)
        .unwrap_or_else(VlessStream::tcp_none);

    let mut node = Proxy::default();
    init_vless(
        &mut node,
        VlessSpec {
            group: V2RAY_DEFAULT_GROUP,
            remark: &format!("{add}:{port}"),
            add: &add,
            port,
            id: &id,
            flow: &flow,
            net: &st.net,
            fake_type: &st.fake_type,
            path: &st.path,
            host: &st.host,
            security: &st.security,
            sni: &st.sni,
            fp: &st.fp,
            pbk: &st.pbk,
            sid: &st.sid,
            flags: NodeFlags {
                scv: st.scv,
                ..NodeFlags::default()
            },
        },
    );
    Some(node)
}

struct VlessStream {
    net: String,
    fake_type: String,
    path: String,
    host: String,
    security: String,
    sni: String,
    fp: String,
    pbk: String,
    sid: String,
    scv: TriBool,
}

impl VlessStream {
    fn tcp_none() -> Self {
        Self {
            net: "tcp".to_string(),
            fake_type: String::new(),
            path: String::new(),
            host: String::new(),
            security: "none".to_string(),
            sni: String::new(),
            fp: String::new(),
            pbk: String::new(),
            sid: String::new(),
            scv: TriBool::Undef,
        }
    }
}

fn read_vless_stream(stream: &Map<String, Value>) -> VlessStream {
    let mut st = VlessStream::tcp_none();
    let raw_net = json_map_str(stream, "network");
    if !raw_net.is_empty() {
        st.net = raw_net;
    }
    let raw_sec = json_map_str(stream, "security");
    if !raw_sec.is_empty() {
        st.security = raw_sec;
    }

    match st.net.as_str() {
        "ws" => {
            if let Some(ws) = json_map_icase(stream, "wsSettings").and_then(Value::as_object) {
                st.path = json_map_str(ws, "path");
                if let Some(hdr) = ws.get("headers").and_then(Value::as_object) {
                    st.host = json_map_str(hdr, "Host");
                }
            }
        }
        "httpupgrade" => {
            if let Some(hu) =
                json_map_icase(stream, "httpupgradeSettings").and_then(Value::as_object)
            {
                st.path = json_map_str(hu, "path");
                st.host = json_map_str(hu, "host");
                if st.host.is_empty() {
                    if let Some(hdr) = hu.get("headers").and_then(Value::as_object) {
                        st.host = json_map_icase(hdr, "Host")
                            .map(crate::parser::uri_common::json_val_str)
                            .unwrap_or_default();
                    }
                }
            }
        }
        "grpc" => {
            if let Some(grpc) = json_map_icase(stream, "grpcSettings").and_then(Value::as_object) {
                st.path = json_map_str(grpc, "serviceName");
            }
        }
        "tcp" => {
            let (fake_type, path, host) = get_tcp_header_value(stream);
            st.fake_type = fake_type;
            st.path = path;
            st.host = host;
        }
        _ => {}
    }

    match st.security.as_str() {
        "tls" => {
            if let Some(tls) = json_map_icase(stream, "tlsSettings").and_then(Value::as_object) {
                st.sni = json_map_str(tls, "serverName");
                st.fp = json_map_str(tls, "fingerprint");
                let scv_raw = json_map_str(tls, "allowInsecure");
                if !scv_raw.is_empty() {
                    st.scv = TriBool::parse(&scv_raw);
                }
            }
        }
        "xtls" => {
            if let Some(xtls) = json_map_icase(stream, "xtlsSettings").and_then(Value::as_object) {
                st.sni = json_map_str(xtls, "serverName");
                st.fp = json_map_str(xtls, "fingerprint");
                let scv_raw = json_map_str(xtls, "allowInsecure");
                if !scv_raw.is_empty() {
                    st.scv = TriBool::parse(&scv_raw);
                }
            }
        }
        "reality" => {
            if let Some(real) =
                json_map_icase(stream, "realitySettings").and_then(Value::as_object)
            {
                st.sni = json_map_str(real, "serverName");
                st.fp = json_map_str(real, "fingerprint");
                st.pbk = json_map_str(real, "publicKey");
                st.sid = json_map_str(real, "shortId");
            }
        }
        _ => {}
    }
    st
}
