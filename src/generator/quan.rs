//! Quantumult exporter mirroring `proxyToQuan()`.
//!
//! Emits `[SERVER]`, Base64-encoded `[POLICY]` blocks, and rules via
//! [`ruleset_to_surge`] with `surge_ver = -2`. Fixes C++ uninitialized `scv`
//! outside VMess, SS `nodelist` missing `?` before `&group=`, and inverted
//! `celluar` matching in SSID policy groups.

use std::collections::HashSet;

use crate::generator::matcher::resolve_group_members;
use crate::generator::quan_quanx::{format_ssr_uri, prepare_remark};
use crate::generator::ruleconvert::ruleset_to_surge;
use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyGroupConfig, ProxyGroupType, ProxyType, RulesetContent};
use crate::utils::base64::{base64_encode, url_safe_base64_encode};
use crate::utils::ini_reader::{IniReader, NONAME_KEY};
use crate::utils::regexp::reg_get_captures;
use crate::utils::string::{join, replace_all_distinct, trim_of};
use crate::utils::urlencode::url_encode;
use crate::utils::TriBool;

const CELLUAR_MATCHER: &str = r"^(.*?),?celluar\s?=\s?(.*?)(,.*)$";

/// Exports `nodes`, `extra_proxy_group`, and `ruleset_content` into Quantumult
/// INI format (or a Base64-encoded URI list when `ext.nodelist` is `true`).
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::{quan::proxy_to_quan, ExtraSettings};
/// use subconverter_rs::model::{Proxy, ProxyType};
/// use subconverter_rs::utils::base64::base64_decode;
///
/// let mut nodes = vec![Proxy {
///     proxy_type: ProxyType::Shadowsocks,
///     remark: "SG-01".into(),
///     group: "MyGroup".into(),
///     hostname: "sg.example.com".into(),
///     port: 8388,
///     encrypt_method: "aes-256-gcm".into(),
///     password: "pw".into(),
///     ..Proxy::default()
/// }];
/// let mut ext = ExtraSettings::default();
/// ext.nodelist = true;
/// let decoded = base64_decode(&proxy_to_quan(&mut nodes, "", &[], &[], &ext), false);
/// assert!(decoded.contains("/?group="));
/// ```
pub fn proxy_to_quan(
    nodes: &mut [Proxy],
    base_conf: &str,
    ruleset_content: &[RulesetContent],
    extra_proxy_group: &[ProxyGroupConfig],
    ext: &ExtraSettings,
) -> String {
    let mut ini = IniReader::new();
    ini.store_any_line = true;
    if !ext.nodelist && ini.parse(base_conf).is_err() {
        return String::new();
    }

    ini.clear_section("SERVER");
    let mut remarks_seen = HashSet::new();
    let mut nodelist = Vec::with_capacity(nodes.len());

    for node in nodes.iter_mut() {
        prepare_remark(node, ext, &mut remarks_seen);
        // Fix C++ bug where `scv` was only initialized in the VMess branch.
        let mut scv = ext.skip_cert_verify;
        scv.define(node.allow_insecure);

        let Some(proxy) = format_quan_node(node, scv, ext.nodelist) else {
            continue;
        };
        ini.set("SERVER", NONAME_KEY, &proxy);
        nodelist.push(node.clone());
    }

    if ext.nodelist {
        let all_nodes = ini.get_all("SERVER", NONAME_KEY);
        return base64_encode(&join(&all_nodes, "\n"));
    }

    emit_quan_policies(&mut ini, extra_proxy_group, &nodelist);

    if ext.enable_rule_generator {
        ruleset_to_surge(
            &mut ini,
            ruleset_content,
            -2,
            ext.overwrite_original_rules,
            "",
            ext.max_allowed_rules,
        );
    }
    ini.to_ini_string()
}

fn format_quan_node(node: &Proxy, scv: TriBool, nodelist: bool) -> Option<String> {
    match node.proxy_type {
        ProxyType::VMess => Some(format_quan_vmess(node, scv, nodelist)),
        ProxyType::ShadowsocksR => Some(format_quan_ssr(node, nodelist)),
        ProxyType::Shadowsocks => Some(format_quan_ss(node, nodelist)),
        ProxyType::HTTP | ProxyType::HTTPS => Some(format_quan_proxy_upstream(
            node, "http", "http", scv, nodelist,
        )),
        ProxyType::SOCKS5 => Some(format_quan_proxy_upstream(
            node, "socks", "socks", scv, nodelist,
        )),
        _ => None,
    }
}

fn format_quan_vmess(node: &Proxy, scv: TriBool, nodelist: bool) -> String {
    let method = if node.encrypt_method == "auto" {
        "chacha20-ietf-poly1305"
    } else {
        &node.encrypt_method
    };
    let mut out = format!(
        "{} = vmess, {}, {}, {method}, \"{}\", group={}",
        node.remark, node.hostname, node.port, node.user_id, node.group
    );
    if node.tls_secure {
        out.push_str(&format!(", over-tls=true, tls-host={}", node.host));
        append_certificate(&mut out, scv);
    }
    if node.transfer_protocol == "ws" {
        out.push_str(&format!(
            ", obfs=ws, obfs-path=\"{}\", obfs-header=\"Host: {}",
            node.path, node.host
        ));
        if !node.edge.is_empty() {
            out.push_str("[Rr][Nn]Edge: ");
            out.push_str(&node.edge);
        }
        out.push('"');
    }
    if nodelist {
        format!("vmess://{}", url_safe_base64_encode(&out))
    } else {
        out
    }
}

fn format_quan_ssr(node: &Proxy, nodelist: bool) -> String {
    if nodelist {
        return format_ssr_uri(node);
    }
    let mut out = format!(
        "{} = shadowsocksr, {}, {}, {}, \"{}\", group={}, protocol={}, obfs={}",
        node.remark,
        node.hostname,
        node.port,
        node.encrypt_method,
        node.password,
        node.group,
        node.protocol,
        node.obfs
    );
    if !node.protocol_param.is_empty() {
        out.push_str(", protocol_param=");
        out.push_str(&node.protocol_param);
    }
    if !node.obfs_param.is_empty() {
        out.push_str(", obfs_param=");
        out.push_str(&node.obfs_param);
    }
    out
}

fn format_quan_ss(node: &Proxy, nodelist: bool) -> String {
    if nodelist {
        let userinfo = url_safe_base64_encode(&format!("{}:{}", node.encrypt_method, node.password));
        let mut uri = format!("ss://{userinfo}@{}:{}", node.hostname, node.port);
        // Fix C++ missing `?` before `&group=` when plugin is absent.
        if !node.plugin.is_empty() && !node.plugin_option.is_empty() {
            let plugin = url_encode(&format!("{};{}", node.plugin, node.plugin_option));
            uri.push_str(&format!(
                "/?plugin={plugin}&group={}",
                url_safe_base64_encode(&node.group)
            ));
        } else {
            uri.push_str(&format!("/?group={}", url_safe_base64_encode(&node.group)));
        }
        uri.push('#');
        uri.push_str(&url_encode(&node.remark));
        return uri;
    }

    let mut out = format!(
        "{} = shadowsocks, {}, {}, {}, \"{}\", group={}",
        node.remark, node.hostname, node.port, node.encrypt_method, node.password, node.group
    );
    if node.plugin == "obfs-local" && !node.plugin_option.is_empty() {
        out.push_str(", ");
        out.push_str(&replace_all_distinct(&node.plugin_option, ";", ", "));
    }
    out
}

fn format_quan_proxy_upstream(
    node: &Proxy,
    kind: &str,
    scheme: &str,
    scv: TriBool,
    nodelist: bool,
) -> String {
    let mut out = format!(
        "{} = {kind}, upstream-proxy-address={}, upstream-proxy-port={}, group={}",
        node.remark, node.hostname, node.port, node.group
    );
    if !node.username.is_empty() && !node.password.is_empty() {
        out.push_str(&format!(
            ", upstream-proxy-auth=true, upstream-proxy-username={}, upstream-proxy-password={}",
            node.username, node.password
        ));
    } else {
        out.push_str(", upstream-proxy-auth=false");
    }
    if node.tls_secure {
        out.push_str(", over-tls=true");
        if !node.host.is_empty() {
            out.push_str(", tls-host=");
            out.push_str(&node.host);
        }
        append_certificate(&mut out, scv);
    }
    if nodelist {
        format!("{scheme}://{}", url_safe_base64_encode(&out))
    } else {
        out
    }
}

fn append_certificate(out: &mut String, scv: TriBool) {
    if !scv.is_undef() {
        out.push_str(if scv.get(false) {
            ", certificate=0"
        } else {
            ", certificate=1"
        });
    }
}

fn emit_quan_policies(ini: &mut IniReader, groups: &[ProxyGroupConfig], nodelist: &[Proxy]) {
    ini.clear_section("POLICY");
    for group in groups {
        let mut policy_type = match group.group_type {
            ProxyGroupType::Select | ProxyGroupType::Fallback => "static",
            ProxyGroupType::URLTest => "auto",
            ProxyGroupType::LoadBalance => "balance, round-robin",
            ProxyGroupType::SSID => {
                emit_quan_ssid(ini, group);
                continue;
            }
            _ => continue,
        };

        let mut filtered = resolve_group_members(group, nodelist, true);
        if filtered.is_empty() {
            filtered.push("direct".to_string());
        }
        if filtered.len() < 2 {
            policy_type = "static";
        }
        let mut body = format!("{} : {policy_type}", group.name);
        if policy_type == "static" {
            body.push_str(", ");
            body.push_str(&filtered[0]);
        }
        body.push('\n');
        body.push_str(&join(&filtered, "\n"));
        body.push('\n');
        ini.set("POLICY", NONAME_KEY, &base64_encode(&body));
    }
}

fn emit_quan_ssid(ini: &mut IniReader, group: &ProxyGroupConfig) {
    let Some((first, rest)) = group.proxies.split_first() else {
        return;
    };
    let mut header = format!("{} : wifi = {first}", group.name);
    let mut content = String::new();
    let mut celluar = String::new();

    for item in rest {
        // Fix C++ inverted condition that kept raw line on match and leaked stale captures.
        if let Some(caps) = reg_get_captures(item, CELLUAR_MATCHER) {
            let rem_a = caps.get(1).map_or("", String::as_str);
            if let Some(matched) = caps.get(2) {
                celluar = matched.clone();
            }
            let rem_b = caps.get(3).map_or("", String::as_str);
            content.push_str(rem_a);
            content.push_str(rem_b);
            content.push('\n');
        } else {
            content.push_str(item);
            content.push('\n');
        }
    }
    if !celluar.is_empty() {
        header.push_str(", celluar = ");
        header.push_str(&celluar);
    }
    let body = replace_all_distinct(&trim_of(&content, ',', true, true), ",", "\n");
    let full = format!("{header}\n{body}");
    ini.set("POLICY", NONAME_KEY, &base64_encode(&full));
}
