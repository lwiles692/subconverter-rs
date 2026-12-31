//! Surge 6 `[Proxy]` VLESS line parser mirroring `explodeSurge()` `case "vless"_hash`.

use crate::model::proxy::V2RAY_DEFAULT_GROUP;
use crate::model::Proxy;
use crate::parser::uri_common::{init_vless, NodeFlags, VlessSpec};
use crate::utils::string::{to_u16, trim_of};
use crate::utils::TriBool;

use super::parse_kv_items;

/// Parses a Surge 6 `vless, server, port, ...` line into `node`.
pub(super) fn parse_vless(remark: &str, configs: &[&str], node: &mut Proxy) -> bool {
    if configs.len() < 3 {
        return false;
    }
    let server = configs[1].trim();
    let port = to_u16(configs[2].trim(), 0);
    if port == 0 {
        return false;
    }

    let (mut id, mut flow, mut sni, mut fp, mut pbk, mut sid) = (
        "", "", "", "", "", "",
    );
    let (mut security, mut vnet) = ("none", "tcp");
    let mut ws_http_upgrade = false;
    let mut path = String::new();
    let mut host = String::new();
    let mut flags = NodeFlags::default();

    for (k, v) in parse_kv_items(&configs[3..]) {
        match k {
            "username" => id = v,
            "flow" => flow = v,
            "tls" => {
                if v == "true" {
                    security = "tls";
                }
            }
            "sni" => sni = v,
            "reality-public-key" => pbk = v,
            "reality-short-id" => sid = v,
            "client-fingerprint" => fp = v,
            "ws" => {
                if v == "true" {
                    vnet = "ws";
                } else if vnet == "ws" {
                    vnet = "tcp";
                }
            }
            "ws-http-upgrade" => {
                ws_http_upgrade = v == "true";
            }
            "grpc" => {
                if v == "true" {
                    vnet = "grpc";
                }
            }
            "ws-path" | "grpc-service-name" => path = v.to_string(),
            "obfs-host" => host = v.to_string(),
            "ws-headers" => apply_vless_ws_headers(v, &mut host),
            "udp-relay" => flags.udp = TriBool::parse(v),
            "tfo" => flags.tfo = TriBool::parse(v),
            "skip-cert-verify" => flags.scv = TriBool::parse(v),
            _ => {}
        }
    }

    if ws_http_upgrade && vnet == "ws" {
        vnet = "httpupgrade";
    }
    if !pbk.is_empty() {
        security = "reality";
    }
    let final_remark = if remark.is_empty() {
        format!("{server}:{port}")
    } else {
        remark.to_string()
    };

    init_vless(
        node,
        VlessSpec {
            group: V2RAY_DEFAULT_GROUP,
            remark: &final_remark,
            add: server,
            port,
            id,
            flow,
            net: vnet,
            fake_type: "",
            path: &path,
            host: &host,
            security,
            sni,
            fp,
            pbk,
            sid,
            flags,
        },
    );
    true
}

fn apply_vless_ws_headers(raw: &str, host: &mut String) {
    let unquoted = trim_of(raw, '"', true, true);
    for entry in unquoted.split('|') {
        let Some((hk, hv)) = entry.trim().split_once(':') else {
            continue;
        };
        let key = trim_of(hk.trim(), '"', true, true);
        if key.trim().eq_ignore_ascii_case("host") {
            *host = trim_of(hv.trim(), '"', true, true).trim().to_string();
        }
    }
}
