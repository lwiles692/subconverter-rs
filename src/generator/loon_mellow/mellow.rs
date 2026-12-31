//! Mellow exporter mirroring `proxyToMellow()` while reading directly from
//! `&Proxy` (fixing the C++ empty local variables bug).

use std::collections::HashSet;

use crate::generator::matcher::{process_remark, resolve_group_members};
use crate::generator::ruleconvert::ruleset_to_surge;
use crate::generator::surge_nodes::tribool_str;
use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyGroupConfig, ProxyGroupType, RulesetContent};
use crate::utils::base64::url_safe_base64_encode;
use crate::utils::ini_reader::{IniReader, NONAME_KEY};
use crate::utils::string::join;
use crate::utils::urlencode::url_encode;

/// Implements [`super::proxy_to_mellow`].
pub(super) fn proxy_to_mellow_impl(
    nodes: &mut [Proxy],
    base_conf: &str,
    ruleset_content: &[RulesetContent],
    extra_proxy_group: &[ProxyGroupConfig],
    ext: &ExtraSettings,
) -> String {
    let mut ini = IniReader::new();
    ini.store_any_line = true;
    if ini.parse(base_conf).is_err() {
        return String::new();
    }

    let mut remarks_seen = HashSet::new();
    let mut accepted_remarks = Vec::new();
    let mut nodelist = Vec::with_capacity(nodes.len());

    for node in nodes.iter_mut() {
        if ext.append_proxy_type {
            node.remark = format!("[{}] {}", node.proxy_type.as_name(), node.remark);
        }
        process_remark(&mut node.remark, &mut remarks_seen, true);

        let Some(proxy) = format_mellow_node(node, ext) else {
            continue;
        };
        ini.set("Endpoint", NONAME_KEY, &proxy);
        accepted_remarks.push(node.remark.clone());
        nodelist.push(node.clone());
    }

    for group in extra_proxy_group {
        if !matches!(
            group.group_type,
            ProxyGroupType::Select
                | ProxyGroupType::URLTest
                | ProxyGroupType::Fallback
                | ProxyGroupType::LoadBalance
        ) {
            continue;
        }
        let mut filtered = resolve_group_members(group, &nodelist, false);
        if filtered.is_empty() {
            if accepted_remarks.is_empty() {
                filtered.push("DIRECT".to_string());
            } else {
                filtered = accepted_remarks.clone();
            }
        }
        let line = format!(
            "{}, {}, latency, interval=300, timeout=6",
            group.name,
            join(&filtered, ":")
        );
        ini.set("EndpointGroup", NONAME_KEY, &line);
    }

    if ext.enable_rule_generator {
        ruleset_to_surge(
            &mut ini,
            ruleset_content,
            0,
            ext.overwrite_original_rules,
            "",
            ext.max_allowed_rules,
        );
    }
    ini.to_ini_string()
}

fn format_mellow_node(node: &Proxy, ext: &ExtraSettings) -> Option<String> {
    use crate::model::ProxyType;

    let mut tfo = ext.tfo;
    let mut scv = ext.skip_cert_verify;
    tfo.define(node.tcp_fast_open);
    scv.define(node.allow_insecure);

    match node.proxy_type {
        ProxyType::Shadowsocks => {
            if !node.plugin.is_empty() {
                return None;
            }
            let auth = url_safe_base64_encode(&format!("{}:{}", node.encrypt_method, node.password));
            Some(format!(
                "{}, ss, ss://{auth}@{}:{}",
                node.remark, node.hostname, node.port
            ))
        }
        ProxyType::VMess => Some(format_mellow_vmess(node, tfo, scv)),
        ProxyType::SOCKS5 => Some(format!(
            "{}, builtin, socks, address={}, port={}, user={}, pass={}",
            node.remark, node.hostname, node.port, node.username, node.password
        )),
        ProxyType::HTTP => Some(format!(
            "{}, builtin, http, address={}, port={}, user={}, pass={}",
            node.remark, node.hostname, node.port, node.username, node.password
        )),
        _ => None,
    }
}

fn format_mellow_vmess(
    node: &Proxy,
    tfo: crate::utils::TriBool,
    scv: crate::utils::TriBool,
) -> String {
    let mut out = format!(
        "{}, vmess1, vmess1://{}@{}:{}{}?network={}",
        node.remark, node.user_id, node.hostname, node.port, node.path, node.transfer_protocol
    );
    match node.transfer_protocol.as_str() {
        "ws" => {
            out.push_str("&ws.host=");
            out.push_str(&url_encode(&node.host));
        }
        "http" if !node.host.is_empty() => {
            out.push_str("&http.host=");
            out.push_str(&url_encode(&node.host));
        }
        "quic" if !node.quic_secure.is_empty() => {
            out.push_str(&format!(
                "&quic.security={}&quic.key={}",
                node.quic_secure, node.quic_secret
            ));
        }
        _ => {}
    }
    out.push_str(if node.tls_secure {
        "&tls=true"
    } else {
        "&tls=false"
    });
    if node.tls_secure && !node.host.is_empty() {
        out.push_str("&tls.servername=");
        out.push_str(&url_encode(&node.host));
    }
    if !scv.is_undef() {
        out.push_str("&tls.allowinsecure=");
        out.push_str(tribool_str(scv));
    }
    if !tfo.is_undef() {
        out.push_str("&sockopt.tcpfastopen=");
        out.push_str(tribool_str(tfo));
    }
    out
}
