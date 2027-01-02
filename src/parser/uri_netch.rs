//! Netch URI (`Netch://...`) and desktop JSON configuration parsers.

use serde_json::Value;

use crate::model::proxy::{
    parse_snell_version, HTTP_DEFAULT_GROUP, SNELL_DEFAULT_GROUP, SOCKS_DEFAULT_GROUP,
    SSR_DEFAULT_GROUP, SS_DEFAULT_GROUP, TROJAN_DEFAULT_GROUP, V2RAY_DEFAULT_GROUP,
};
use crate::model::{Proxy, ProxyType};
use crate::parser::ss_ssr::is_plain_ss;
use crate::parser::uri_common::{
    init_http, init_snell, init_socks, init_ss, init_ssr, init_trojan, init_vmess, json_str,
    non_empty_or, NodeFlags, SnellSpec, VmessSpec,
};
use crate::utils::base64::{base64_encode, url_safe_base64_decode};
use crate::utils::string::to_u16;
use crate::utils::TriBool;

/// Parses a `Netch://` Base64-encoded JSON proxy link into `node`.
pub fn explode_netch(link: &str, node: &mut Proxy) {
    let Some(raw) = link.strip_prefix("Netch://") else {
        return;
    };
    let decoded = url_safe_base64_decode(raw);
    let Ok(val @ Value::Object(_)) = serde_json::from_str::<Value>(&decoded) else {
        return;
    };
    let port = to_u16(&json_str(&val, "Port"), 0);
    if port == 0 {
        return;
    }
    let ptype = json_str(&val, "Type");
    let group = json_str(&val, "Group");
    let address = json_str(&val, "Hostname");
    let remark = non_empty_or(json_str(&val, "Remark"), &format!("{address}:{port}"));
    let flags = NodeFlags {
        udp: TriBool::parse(&json_str(&val, "EnableUDP")),
        tfo: TriBool::parse(&json_str(&val, "EnableTFO")),
        scv: TriBool::parse(&json_str(&val, "AllowInsecure")),
    };
    let method = json_str(&val, "EncryptMethod");
    let password = json_str(&val, "Password");

    match ptype.as_str() {
        "SS" => {
            let g = non_empty_or(group, SS_DEFAULT_GROUP);
            let plugin = (json_str(&val, "Plugin"), json_str(&val, "PluginOption"));
            init_ss(node, (&g, &remark, &address, port), (&password, &method), (&plugin.0, &plugin.1), flags);
        }
        "SSR" => explode_netch_ssr(&val, (&group, &remark, &address, port), (&password, &method), flags, node),
        "VMess" => {
            let g = non_empty_or(group, V2RAY_DEFAULT_GROUP);
            let (id, net, fake, path, host, edge, tls, sni) = (
                json_str(&val, "UserID"),
                json_str(&val, "TransferProtocol"),
                json_str(&val, "FakeType"),
                json_str(&val, "Path"),
                json_str(&val, "Host"),
                json_str(&val, "Edge"),
                json_str(&val, "TLSSecure"),
                json_str(&val, "ServerName"),
            );
            init_vmess(
                node,
                VmessSpec {
                    group: &g,
                    remark: &remark,
                    add: &address,
                    port,
                    fake_type: &fake,
                    id: &id,
                    aid: to_u16(&json_str(&val, "AlterID"), 0),
                    net: &net,
                    cipher: &method,
                    path: &path,
                    host: &host,
                    edge: &edge,
                    tls: &tls,
                    sni: &sni,
                    flags,
                },
            );
        }
        "Socks5" => {
            let g = non_empty_or(group, SOCKS_DEFAULT_GROUP);
            init_socks(node, (&g, &remark, &address, port), (&json_str(&val, "Username"), &password), flags);
        }
        "HTTP" | "HTTPS" => {
            let g = non_empty_or(group, HTTP_DEFAULT_GROUP);
            init_http(node, (&g, &remark, &address, port), (&json_str(&val, "Username"), &password), ptype == "HTTPS", flags);
        }
        "Trojan" => {
            let g = non_empty_or(group, TROJAN_DEFAULT_GROUP);
            let (net, host, path) = (
                json_str(&val, "TransferProtocol"),
                json_str(&val, "Host"),
                json_str(&val, "Path"),
            );
            init_trojan(node, (&g, &remark, &address, port), &password, (&net, &host, &path), json_str(&val, "TLSSecure") == "true", flags);
        }
        "Snell" => {
            let Some(version) = parse_snell_version(&json_str(&val, "SnellVersion"), 0) else {
                return;
            };
            let g = non_empty_or(group, SNELL_DEFAULT_GROUP);
            let (obfs, host, obfs_uri) = (
                json_str(&val, "OBFS"),
                json_str(&val, "Host"),
                json_str(&val, "OBFSUri"),
            );
            let reuse = TriBool::parse(&json_str(&val, "SnellReuse"));
            let mode = json_str(&val, "SnellMode");
            let userkey = json_str(&val, "SnellUserKey");
            init_snell(
                node,
                SnellSpec {
                    group: &g,
                    remark: &remark,
                    add: &address,
                    port,
                    psk: &password,
                    obfs: &obfs,
                    obfs_host: &host,
                    obfs_uri: &obfs_uri,
                    version,
                    reuse,
                    mode: mode.trim(),
                    userkey: &userkey,
                    flags,
                },
            );
        }
        _ => {}
    }
}

fn explode_netch_ssr(
    val: &Value,
    ep: (&str, &str, &str, u16),
    auth: (&str, &str),
    flags: NodeFlags,
    node: &mut Proxy,
) {
    let protocol = json_str(val, "Protocol");
    let obfs = json_str(val, "OBFS");
    if is_plain_ss(auth.1, &protocol, &obfs) {
        let g = non_empty_or(ep.0.to_string(), SS_DEFAULT_GROUP);
        let plugin = (json_str(val, "Plugin"), json_str(val, "PluginOption"));
        init_ss(node, (&g, ep.1, ep.2, ep.3), auth, (&plugin.0, &plugin.1), flags);
    } else {
        let g = non_empty_or(ep.0.to_string(), SSR_DEFAULT_GROUP);
        let proto_p = json_str(val, "ProtocolParam");
        let obfs_p = json_str(val, "OBFSParam");
        init_ssr(node, (&g, ep.1, ep.2, ep.3), auth, (&protocol, &proto_p), (&obfs, &obfs_p), flags);
    }
}

/// Parses a Netch desktop JSON configuration containing a `"Server"` array.
pub fn explode_netch_conf(content: &str, nodes: &mut Vec<Proxy>) {
    let Ok(Value::Object(root)) = serde_json::from_str::<Value>(content) else {
        return;
    };
    let Some(Value::Array(servers)) = root.get("Server") else {
        return;
    };
    for srv in servers {
        let Ok(serialized) = serde_json::to_string(srv) else {
            continue;
        };
        let mut node = Proxy::default();
        explode_netch(&format!("Netch://{}", base64_encode(&serialized)), &mut node);
        if node.proxy_type != ProxyType::Unknown {
            node.id = nodes.len() as u32;
            nodes.push(node);
        }
    }
}
