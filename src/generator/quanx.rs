//! Quantumult X exporter mirroring `proxyToQuanX()`.
//!
//! Direct-saves standard QuanX sections, emits `[server_local]` and `[policy]`,
//! preserves trailing `img-url` policy options, and delegates rules to
//! [`ruleset_to_surge`] with `surge_ver = -1`. Fixes the C++ bug where `<2`-node
//! groups forced to `static` still emitted `check-interval=` and `tolerance=`.

use std::collections::HashSet;

use crate::generator::matcher::resolve_group_members;
use crate::generator::quan_quanx::{extract_trailing_option, prepare_remark, tribool_flag};
use crate::generator::ruleconvert::ruleset_to_surge;
use crate::generator::ExtraSettings;
use crate::model::{Proxy, ProxyGroupConfig, ProxyGroupType, ProxyType, RulesetContent};
use crate::utils::ini_reader::{IniReader, NONAME_KEY};
use crate::utils::network::wrap_ipv6_brackets;
use crate::utils::string::{join, replace_all_distinct};
use crate::utils::urlencode::get_url_arg;
use crate::utils::TriBool;

const DIRECT_SAVE_SECTIONS: &[&str] = &[
    "general",
    "dns",
    "rewrite_remote",
    "rewrite_local",
    "task_local",
    "mitm",
    "server_remote",
];

/// Exports `nodes`, `extra_proxy_group`, and `ruleset_content` into Quantumult X
/// INI format (or plain newline-joined server lines when `ext.nodelist` is `true`).
///
/// # Example
///
/// ```
/// use subconverter_rs::generator::{quanx::proxy_to_quanx, ExtraSettings};
/// use subconverter_rs::model::{Proxy, ProxyType};
///
/// let mut nodes = vec![Proxy {
///     proxy_type: ProxyType::Trojan,
///     remark: "JP-01".into(),
///     hostname: "jp.example.com".into(),
///     port: 443,
///     password: "secret".into(),
///     tls_secure: true,
///     host: "jp.example.com".into(),
///     ..Proxy::default()
/// }];
/// let mut ext = ExtraSettings::default();
/// ext.nodelist = true;
/// let out = proxy_to_quanx(&mut nodes, "", &[], &[], &ext);
/// assert!(out.starts_with("trojan = jp.example.com:443"));
/// assert!(out.ends_with(", tag=JP-01"));
/// ```
pub fn proxy_to_quanx(
    nodes: &mut [Proxy],
    base_conf: &str,
    ruleset_content: &[RulesetContent],
    extra_proxy_group: &[ProxyGroupConfig],
    ext: &ExtraSettings,
) -> String {
    let mut ini = IniReader::new();
    ini.store_any_line = true;
    for sec in DIRECT_SAVE_SECTIONS {
        ini.add_direct_save_section(sec);
    }
    if !ext.nodelist && ini.parse(base_conf).is_err() {
        return String::new();
    }

    ini.clear_section("server_local");
    let mut remarks_seen = HashSet::new();
    let mut nodelist = Vec::with_capacity(nodes.len());

    for node in nodes.iter_mut() {
        prepare_remark(node, ext, &mut remarks_seen);
        let Some(proxy) = format_quanx_node(node, ext) else {
            continue;
        };
        ini.set("server_local", NONAME_KEY, &proxy);
        nodelist.push(node.clone());
    }

    if ext.nodelist {
        return join(&ini.get_all("server_local", NONAME_KEY), "\n");
    }

    let original_groups = ini.get_items("policy");
    ini.clear_section("policy");
    emit_quanx_policies(&mut ini, extra_proxy_group, &nodelist, &original_groups);

    if ext.enable_rule_generator {
        ruleset_to_surge(
            &mut ini,
            ruleset_content,
            -1,
            ext.overwrite_original_rules,
            &ext.managed_config_prefix,
            ext.max_allowed_rules,
        );
    }
    ini.to_ini_string()
}

fn format_quanx_node(node: &Proxy, ext: &ExtraSettings) -> Option<String> {
    let mut udp = ext.udp;
    let mut tfo = ext.tfo;
    let mut scv = ext.skip_cert_verify;
    let mut tls13 = ext.tls13;
    udp.define(node.udp);
    tfo.define(node.tcp_fast_open);
    scv.define(node.allow_insecure);
    tls13.define(node.tls13);

    let host_port = format!("{}:{}", wrap_ipv6_brackets(&node.hostname), node.port);
    let mut tls_secure = node.tls_secure;
    let mut out = match node.proxy_type {
        ProxyType::VMess => format_vmess(node, &host_port, tls_secure, tls13),
        ProxyType::Shadowsocks => {
            format_ss(node, &host_port, &mut tls_secure, tls13)?
        }
        ProxyType::ShadowsocksR => format_ssr(node, &host_port),
        ProxyType::HTTP | ProxyType::HTTPS => format_http(node, &host_port, tls_secure, tls13),
        ProxyType::Trojan => format_trojan(node, &host_port, tls_secure, tls13),
        ProxyType::SOCKS5 => format_socks5(node, &host_port, tls_secure, tls13),
        ProxyType::AnyTLS => format_anytls(node, &host_port),
        _ => return None,
    };

    if !tfo.is_undef() {
        out.push_str(", fast-open=");
        out.push_str(tribool_flag(tfo));
    }
    if !udp.is_undef() {
        out.push_str(", udp-relay=");
        out.push_str(tribool_flag(udp));
    }
    let is_ss_family = matches!(
        node.proxy_type,
        ProxyType::Shadowsocks | ProxyType::ShadowsocksR
    );
    if tls_secure && !scv.is_undef() && !is_ss_family {
        out.push_str(", tls-verification=");
        out.push_str(if scv.get(false) { "false" } else { "true" });
    }
    out.push_str(", tag=");
    out.push_str(&node.remark);
    Some(out)
}

fn format_vmess(node: &Proxy, host_port: &str, tls_secure: bool, tls13: TriBool) -> String {
    let method = if node.encrypt_method == "auto" {
        "chacha20-ietf-poly1305"
    } else {
        &node.encrypt_method
    };
    let mut out = format!(
        "vmess = {host_port}, method={method}, password={}",
        node.user_id
    );
    if node.alter_id != 0 {
        out.push_str(", aead=false");
    }
    if tls_secure && !tls13.is_undef() {
        out.push_str(", tls13=");
        out.push_str(tribool_flag(tls13));
    }
    if node.transfer_protocol == "ws" {
        let mode = if tls_secure { "wss" } else { "ws" };
        out.push_str(&format!(
            ", obfs={mode}, obfs-host={}, obfs-uri={}",
            node.host, node.path
        ));
    } else if tls_secure {
        out.push_str(&format!(", obfs=over-tls, obfs-host={}", node.host));
    }
    out
}

fn format_ss(
    node: &Proxy,
    host_port: &str,
    tls_secure: &mut bool,
    tls13: TriBool,
) -> Option<String> {
    let mut out = format!(
        "shadowsocks = {host_port}, method={}, password={}",
        node.encrypt_method, node.password
    );
    if node.plugin.is_empty() {
        return Some(out);
    }
    match node.plugin.as_str() {
        "simple-obfs" | "obfs-local" if !node.plugin_option.is_empty() => {
            out.push_str(", ");
            out.push_str(&replace_all_distinct(&node.plugin_option, ";", ", "));
        }
        "simple-obfs" | "obfs-local" => {}
        "v2ray-plugin" => append_v2ray_plugin(&mut out, &node.plugin_option, tls_secure, tls13),
        _ => return None,
    }
    Some(out)
}

fn append_v2ray_plugin(out: &mut String, plugin_option: &str, tls_secure: &mut bool, tls13: TriBool) {
    let opts = replace_all_distinct(plugin_option, ";", "&");
    let mut mode = if get_url_arg(&opts, "mode") == "websocket" {
        "ws"
    } else {
        ""
    };
    let host = get_url_arg(&opts, "host");
    let path = get_url_arg(&opts, "path");
    *tls_secure = opts
        .split('&')
        .any(|kv| matches!(kv, "tls" | "tls=true" | "tls=1"));
    if *tls_secure && mode == "ws" {
        mode = "wss";
        if !tls13.is_undef() {
            out.push_str(", tls13=");
            out.push_str(tribool_flag(tls13));
        }
    }
    out.push_str(", obfs=");
    out.push_str(mode);
    if !host.is_empty() {
        out.push_str(", obfs-host=");
        out.push_str(&host);
    }
    if !path.is_empty() {
        out.push_str(", obfs-uri=");
        out.push_str(&path);
    }
}

fn format_ssr(node: &Proxy, host_port: &str) -> String {
    let mut out = format!(
        "shadowsocks = {host_port}, method={}, password={}, ssr-protocol={}",
        node.encrypt_method, node.password, node.protocol
    );
    if !node.protocol_param.is_empty() {
        out.push_str(", ssr-protocol-param=");
        out.push_str(&node.protocol_param);
    }
    out.push_str(", obfs=");
    out.push_str(&node.obfs);
    if !node.obfs_param.is_empty() {
        out.push_str(", obfs-host=");
        out.push_str(&node.obfs_param);
    }
    out
}

fn format_http(node: &Proxy, host_port: &str, tls_secure: bool, tls13: TriBool) -> String {
    let user = if node.username.is_empty() {
        "none"
    } else {
        &node.username
    };
    let pass = if node.password.is_empty() {
        "none"
    } else {
        &node.password
    };
    let mut out = format!("http = {host_port}, username={user}, password={pass}");
    append_over_tls(&mut out, tls_secure, None, tls13);
    out
}

fn format_trojan(node: &Proxy, host_port: &str, tls_secure: bool, tls13: TriBool) -> String {
    let mut out = format!("trojan = {host_port}, password={}", node.password);
    append_over_tls(&mut out, tls_secure, Some(&node.host), tls13);
    out
}

fn format_socks5(node: &Proxy, host_port: &str, tls_secure: bool, tls13: TriBool) -> String {
    let mut out = format!("socks5 = {host_port}");
    if !node.username.is_empty() && !node.password.is_empty() {
        out.push_str(&format!(
            ", username={}, password={}",
            node.username, node.password
        ));
        append_over_tls(&mut out, tls_secure, Some(&node.host), tls13);
    }
    out
}

fn format_anytls(node: &Proxy, host_port: &str) -> String {
    let mut out = format!("anytls = {host_port}, password={}", node.password);
    if !node.sni.is_empty() {
        out.push_str(", tls-host=");
        out.push_str(&node.sni);
    }
    out
}

fn append_over_tls(out: &mut String, tls_secure: bool, tls_host: Option<&str>, tls13: TriBool) {
    if !tls_secure {
        out.push_str(", over-tls=false");
        return;
    }
    out.push_str(", over-tls=true");
    if let Some(host) = tls_host {
        out.push_str(", tls-host=");
        out.push_str(host);
    }
    if !tls13.is_undef() {
        out.push_str(", tls13=");
        out.push_str(tribool_flag(tls13));
    }
}

fn emit_quanx_policies(
    ini: &mut IniReader,
    groups: &[ProxyGroupConfig],
    nodelist: &[Proxy],
    original_groups: &[(String, String)],
) {
    for group in groups {
        let mut policy_type = match group.group_type {
            ProxyGroupType::Select => "static",
            ProxyGroupType::URLTest => "url-latency-benchmark",
            ProxyGroupType::Fallback => "available",
            ProxyGroupType::LoadBalance => "round-robin",
            ProxyGroupType::SSID => "ssid",
            _ => continue,
        };

        let mut filtered = if group.group_type == ProxyGroupType::SSID {
            group
                .proxies
                .iter()
                .map(|p| replace_all_distinct(p, "=", ":"))
                .collect()
        } else {
            let mut members = resolve_group_members(group, nodelist, true);
            if members.is_empty() {
                members.push("direct".to_string());
            }
            if members.len() < 2 {
                policy_type = "static";
            }
            members
        };

        if let Some(img) = find_quanx_img_url(original_groups, &group.name) {
            filtered.push(img);
        }

        let mut line = format!("{policy_type}={}, {}", group.name, join(&filtered, ", "));
        // Fix C++ bug: check resolved `policy_type` so forced `static` groups omit probe opts.
        if policy_type != "static" && policy_type != "ssid" {
            line.push_str(&format!(", check-interval={}", group.interval));
            if group.tolerance > 0 {
                line.push_str(&format!(", tolerance={}", group.tolerance));
            }
        }
        ini.set("policy", NONAME_KEY, &line);
    }
}

fn find_quanx_img_url(original_groups: &[(String, String)], name: &str) -> Option<String> {
    let (_, val) = original_groups.iter().find(|(_, v)| {
        v.split_once(',')
            .is_some_and(|(group_name, _)| group_name.trim() == name)
    })?;
    extract_trailing_option(val, "img-url")
}
