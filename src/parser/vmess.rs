//! VMess URI and V2RayN/Xray JSON configuration parsers.
//!
//! Dispatches Shadowrocket, StdVMess, Kitsunebi, Quantumult, and V2RayN v1/v2
//! JSON links, and fixes the C++ out-of-bounds read on `configs[1]` prior to
//! checking `configs.len() < 6` in [`explode_quan`].

use serde_json::Value;

use crate::model::proxy::V2RAY_DEFAULT_GROUP;
use crate::model::Proxy;
use crate::parser::uri_common::{init_vmess, json_str, non_empty_or, parse_host_port, NodeFlags, VmessSpec};
use crate::utils::base64::url_safe_base64_decode;
use crate::utils::regexp::{reg_get_captures, reg_replace};
use crate::utils::string::{to_i32, to_u16};
use crate::utils::urlencode::{get_url_arg, url_decode};

pub use crate::parser::uri_vmess_conf::explode_vmess_conf;

/// Dispatches a `vmess://` or `vmess1://` link to the matching format parser.
pub fn explode_vmess(link: &str, node: &mut Proxy) {
    if let Some(rest) = link.strip_prefix("vmess://") {
        if is_shadowrocket_style(rest) {
            explode_shadowrocket(link, node);
            return;
        }
        if rest.contains('@') {
            explode_std_vmess(link, node);
            return;
        }
    } else if let Some(rest) = link.strip_prefix("vmess1://") {
        if rest.contains('?') {
            explode_kitsunebi(link, node);
            return;
        }
    } else {
        return;
    }

    let stripped = link
        .strip_prefix("vmess://")
        .or_else(|| link.strip_prefix("vmess1://"))
        .unwrap_or(link);
    let decoded = url_safe_base64_decode(stripped);
    if decoded.contains(" = ") {
        explode_quan(&decoded, node);
        return;
    }
    explode_v2rayn_json(&decoded, node);
}

fn is_shadowrocket_style(rest: &str) -> bool {
    let Some((left, _)) = rest.split_once('?') else {
        return false;
    };
    !left.is_empty()
        && left
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='))
}

fn explode_v2rayn_json(decoded: &str, node: &mut Proxy) {
    let Ok(val @ Value::Object(_)) = serde_json::from_str::<Value>(decoded) else {
        return;
    };
    let port = to_u16(&json_str(&val, "port"), 0);
    if port == 0 {
        return;
    }
    let version = non_empty_or(json_str(&val, "v"), "1");
    let ps = json_str(&val, "ps");
    let add = json_str(&val, "add").trim().to_string();
    let fake_type = json_str(&val, "type");
    let id = json_str(&val, "id");
    let aid = to_u16(&json_str(&val, "aid"), 0);
    let net = json_str(&val, "net");
    let tls = json_str(&val, "tls");
    let mut host = json_str(&val, "host");
    let sni = json_str(&val, "sni");
    let mut path = String::new();

    match to_i32(&version, 1) {
        1 => {
            if let Some((h, p)) = host.split_once(';') {
                if !p.contains(';') {
                    let h_owned = h.to_string();
                    path = p.to_string();
                    host = h_owned;
                }
            }
        }
        2 => path = json_str(&val, "path"),
        _ => {}
    }

    init_vmess(
        node,
        VmessSpec {
            group: V2RAY_DEFAULT_GROUP,
            remark: &ps,
            add: &add,
            port,
            fake_type: &fake_type,
            id: &id,
            aid,
            net: &net,
            cipher: "auto",
            path: &path,
            host: &host,
            edge: "",
            tls: &tls,
            sni: &sni,
            flags: NodeFlags::default(),
        },
    );
}

/// Parses a standard `vmess://net[+tls]:uuid-aid@host:port[/?query][#remark]` URI.
pub fn explode_std_vmess(link: &str, node: &mut Proxy) {
    let Some(rest) = link.strip_prefix("vmess://") else {
        return;
    };
    let (body, remark) = match rest.rsplit_once('#') {
        Some((b, frag)) => (b, url_decode(frag)),
        None => (rest, String::new()),
    };
    let pattern =
        r"(?i)^([a-z]+)(?:\+([a-z]+))?:([\da-f]{4}(?:[\da-f]{4}-){4}[\da-f]{12})-(\d+)@(.+):(\d+)(?:\/?\?(.*))?$";
    let Some(caps) = reg_get_captures(body, pattern) else {
        return;
    };
    if caps.len() < 7 {
        return;
    }
    let net = caps[1].to_ascii_lowercase();
    let tls = caps[2].to_ascii_lowercase();
    let port = to_u16(&caps[6], 0);
    if port == 0 {
        return;
    }
    let add = &caps[5];
    let addition = caps.get(7).map(String::as_str).unwrap_or("");

    let (mut fake_type, mut host, mut path) = (String::new(), String::new(), String::new());
    match net.as_str() {
        "tcp" | "kcp" => fake_type = get_url_arg(addition, "type"),
        "http" | "ws" => {
            host = get_url_arg(addition, "host");
            path = get_url_arg(addition, "path");
        }
        "quic" => {
            fake_type = get_url_arg(addition, "security");
            host = get_url_arg(addition, "type");
            path = get_url_arg(addition, "key");
        }
        _ => return,
    }
    let remark = non_empty_or(remark, &format!("{add}:{port}"));
    init_vmess(
        node,
        VmessSpec {
            group: V2RAY_DEFAULT_GROUP,
            remark: &remark,
            add,
            port,
            fake_type: &fake_type,
            id: &caps[3],
            aid: to_u16(&caps[4], 0),
            net: &net,
            cipher: "auto",
            path: &path,
            host: &host,
            edge: "",
            tls: &tls,
            sni: "",
            flags: NodeFlags::default(),
        },
    );
}

/// Parses a Shadowrocket-style `vmess://base64(cipher:id@host:port)?...` URI.
pub fn explode_shadowrocket(link: &str, node: &mut Proxy) {
    let Some(rest) = link.strip_prefix("vmess://") else {
        return;
    };
    let (b64, addition) = rest.split_once('?').unwrap_or((rest, ""));
    let decoded = url_safe_base64_decode(b64);
    let Some((cred, addr_port)) = decoded.rsplit_once('@') else {
        return;
    };
    let Some((cipher, id)) = cred.split_once(':') else {
        return;
    };
    let Some((add, port)) = parse_host_port(addr_port) else {
        return;
    };
    let remarks = non_empty_or(url_decode(&get_url_arg(addition, "remarks")), &format!("{add}:{port}"));
    let obfs = get_url_arg(addition, "obfs");
    let (net, host, path) = if !obfs.is_empty() {
        if obfs == "websocket" {
            ("ws".to_string(), get_url_arg(addition, "obfsParam"), get_url_arg(addition, "path"))
        } else {
            ("tcp".to_string(), String::new(), String::new())
        }
    } else {
        (
            non_empty_or(get_url_arg(addition, "network"), "tcp"),
            get_url_arg(addition, "wsHost"),
            get_url_arg(addition, "wspath"),
        )
    };
    let tls = if get_url_arg(addition, "tls") == "1" { "tls" } else { "" };
    init_vmess(
        node,
        VmessSpec {
            group: V2RAY_DEFAULT_GROUP,
            remark: &remarks,
            add: &add,
            port,
            fake_type: "",
            id,
            aid: to_u16(&get_url_arg(addition, "aid"), 0),
            net: &net,
            cipher,
            path: &path,
            host: &host,
            edge: "",
            tls,
            sni: "",
            flags: NodeFlags::default(),
        },
    );
}

/// Parses a Kitsunebi-style `vmess1://id@host:port[/path]?...[#remark]` URI.
pub fn explode_kitsunebi(link: &str, node: &mut Proxy) {
    let Some(rest) = link.strip_prefix("vmess1://") else {
        return;
    };
    let (before_hash, raw_remarks) = rest.split_once('#').unwrap_or((rest, ""));
    let (main, addition) = before_hash.split_once('?').unwrap_or((before_hash, ""));
    let Some((id, addr_rest)) = main.rsplit_once('@') else {
        return;
    };
    let (addr_port, path) = addr_rest
        .split_once('/')
        .map(|(ap, p)| (ap, format!("/{p}")))
        .unwrap_or((addr_rest, String::new()));
    let Some((add, port)) = parse_host_port(addr_port) else {
        return;
    };
    let net = get_url_arg(addition, "network");
    let tls = if get_url_arg(addition, "tls") == "true" { "tls" } else { "" };
    let host = get_url_arg(addition, "ws.host");
    let remarks = non_empty_or(raw_remarks.to_string(), &format!("{add}:{port}"));

    init_vmess(
        node,
        VmessSpec {
            group: V2RAY_DEFAULT_GROUP,
            remark: &remarks,
            add: &add,
            port,
            fake_type: "",
            id,
            aid: 0,
            net: &net,
            cipher: "auto",
            path: &path,
            host: &host,
            edge: "",
            tls,
            sni: "",
            flags: NodeFlags::default(),
        },
    );
}

/// Parses a Quantumult-style VMess line (`remark = vmess, host, port, cipher, id, ...`).
pub fn explode_quan(quan: &str, node: &mut Proxy) {
    let Some((ps_raw, rhs)) = quan.split_once(" = ") else {
        return;
    };
    let mut configs = vec![ps_raw];
    configs.extend(rhs.split(','));
    // Guard length before indexing configs[1] (fixes C++ out-of-bounds read).
    if configs.len() < 6 || configs[1].trim() != "vmess" {
        return;
    }
    let port = to_u16(configs[3].trim(), 0);
    if port == 0 {
        return;
    }
    let (mut group, mut net, mut path, mut host, mut edge, mut tls) = (
        V2RAY_DEFAULT_GROUP.to_string(),
        "tcp".to_string(),
        String::new(),
        String::new(),
        String::new(),
        "",
    );
    for cfg in &configs[6..] {
        let Some((k, v)) = cfg.split_once('=') else {
            continue;
        };
        match (k.trim(), v.trim()) {
            ("group", val) => group = val.to_string(),
            ("over-tls", val) => tls = if val == "true" { "tls" } else { "" },
            ("tls-host", val) => host = val.to_string(),
            ("obfs-path", val) => path = val.replace('"', ""),
            ("obfs", "ws") => net = "ws".to_string(),
            ("obfs-header", val) => apply_quan_headers(val, &mut host, &mut edge),
            _ => {}
        }
    }
    let id = configs[5].replace('"', "").trim().to_string();
    init_vmess(
        node,
        VmessSpec {
            group: &group,
            remark: configs[0].trim(),
            add: configs[2].trim(),
            port,
            fake_type: "none",
            id: &id,
            aid: 0,
            net: &net,
            cipher: configs[4].trim(),
            path: if path.is_empty() { "/" } else { &path },
            host: &host,
            edge: &edge,
            tls,
            sni: "",
            flags: NodeFlags::default(),
        },
    );
}

fn apply_quan_headers(raw: &str, host: &mut String, edge: &mut String) {
    let normalized = reg_replace(&raw.replace('"', ""), r"(?i)\[rn\]", "|", true, false);
    for entry in normalized.split('|') {
        if entry
            .as_bytes()
            .get(..6)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"host: "))
        {
            *host = entry[6..].to_string();
        } else if entry
            .as_bytes()
            .get(..6)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"edge: "))
        {
            *edge = entry[6..].to_string();
        }
    }
}
