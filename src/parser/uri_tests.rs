//! Unit tests for URI, JSON, SSD, subscription sniffing, and info parsers.

use crate::model::proxy::{HYSTERIA2_DEFAULT_GROUP, SS_DEFAULT_GROUP, V2RAY_DEFAULT_GROUP};
use crate::model::{Proxy, ProxyType, RegexMatchConfig};
use crate::parser::info::{
    get_sub_info_from_header, get_sub_info_from_nodes, get_sub_info_from_ssd, sub_info_to_message,
};
use crate::parser::ss_ssr::{
    explode_ss, explode_ss_android, explode_ss_conf, explode_ssd, explode_ssr, explode_ssr_conf,
    explode_sstap,
};
use crate::parser::trojan_misc::{
    explode_anytls, explode_http, explode_http_sub, explode_hysteria2, explode_netch,
    explode_socks, explode_trojan,
};
use crate::parser::vmess::{explode_quan, explode_vmess, explode_vmess_conf};
use crate::parser::{explode, explode_conf_content, explode_sub, extract_clash_proxy_block};
use crate::utils::base64::{base64_encode, url_safe_base64_encode};
use crate::utils::TriBool;

#[test]
fn parses_all_uri_fixture_lines() {
    let content = include_str!("../../tests/fixtures/sub_all_protocols_uri.txt");
    let mut nodes = Vec::new();
    for line in content.lines().filter(|l| !l.trim().is_empty()) {
        let mut node = Proxy::default();
        assert!(explode(line, &mut node), "failed to parse: {line}");
        nodes.push(node);
    }
    assert_eq!(nodes.len(), 17);
    assert_eq!(nodes[0].proxy_type, ProxyType::Shadowsocks);
    assert_eq!(nodes[1].plugin, "obfs-local");
    assert_eq!(nodes[1].plugin_option, "obfs=http;obfs-host=bing.com");
    assert_eq!(nodes[2].remark, "SG SS Legacy");
    assert_eq!(nodes[3].proxy_type, ProxyType::ShadowsocksR);
    assert_eq!(nodes[4].proxy_type, ProxyType::Shadowsocks); // plain/origin upgrade
    assert_eq!(nodes[5].proxy_type, ProxyType::VMess);
    assert_eq!(nodes[7].transfer_protocol, "ws");
    assert_eq!(nodes[8].remark, "DE VMess Std");
    assert_eq!(nodes[9].proxy_type, ProxyType::Trojan);
    assert_eq!(nodes[10].path, "/tjws");
    assert_eq!(nodes[11].proxy_type, ProxyType::SOCKS5);
    assert_eq!(nodes[12].username, "tguser");
    assert_eq!(nodes[13].proxy_type, ProxyType::HTTP);
    assert_eq!(nodes[14].proxy_type, ProxyType::Hysteria2);
    assert_eq!(nodes[15].fingerprint, "AA:BB:CC");
    assert_eq!(nodes[16].proxy_type, ProxyType::AnyTLS);
}

#[test]
fn parses_b64_and_sip008_and_ssd_fixtures() {
    let b64 = include_str!("../../tests/fixtures/sub_all_protocols_b64.txt").trim();
    let mut b64_nodes = Vec::new();
    explode_sub(b64, &mut b64_nodes);
    assert_eq!(b64_nodes.len(), 17);

    let sip008 = include_str!("../../tests/fixtures/sub_sip008.json");
    let mut sip_nodes = Vec::new();
    explode_conf_content(sip008, &mut sip_nodes);
    assert_eq!(sip_nodes.len(), 2);
    assert_eq!(sip_nodes[1].plugin, "obfs-local");

    let ssd = include_str!("../../tests/fixtures/sub_ssd.txt").trim();
    let mut ssd_nodes = Vec::new();
    explode_sub(ssd, &mut ssd_nodes);
    assert_eq!(ssd_nodes.len(), 2);
    assert_eq!(ssd_nodes[0].group, "BenchAir");
    let info = get_sub_info_from_ssd(ssd);
    assert!(info.contains("download="));
    assert!(info.contains("expire="));
}

#[test]
fn ss_plugin_without_semicolon_does_not_wrap() {
    let mut node = Proxy::default();
    let cred = url_safe_base64_encode("aes-256-gcm:pw");
    explode_ss(&format!("ss://{cred}@1.2.3.4:8388/?plugin=obfs-local#Test"), &mut node);
    assert_eq!(node.proxy_type, ProxyType::Shadowsocks);
    assert_eq!(node.plugin, "obfs-local");
    assert_eq!(node.plugin_option, "");
    assert_eq!(node.group, SS_DEFAULT_GROUP);
}

#[test]
fn ss_ipv6_and_2022_plaintext_and_ssd_no_stale_remarks() {
    let mut node = Proxy::default();
    explode_ss("ss://2022-blake3-aes-128-gcm:key==@[::1]:8388#V6", &mut node);
    assert_eq!(node.hostname, "[::1]");
    assert_eq!(node.port, 8388);
    assert_eq!(node.password, "key==");

    let payload = r#"{"airport":"A","port":8388,"encryption":"aes-256-gcm","password":"p","servers":{"a":{"server":"1.1.1.1","remarks":"First"},"b":{"server":"2.2.2.2"}}}"#;
    let mut nodes = Vec::new();
    explode_ssd(&format!("ssd://{}", url_safe_base64_encode(payload)), &mut nodes);
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].remark, "First");
    assert_eq!(nodes[1].remark, "");
}

#[test]
fn ss_conf_and_libev_and_android_and_sstap() {
    let ss_cfg = r#"{"version":1,"servers":[{"server":"9.9.9.9","server_port":8388,"password":"pw","method":"aes-256-gcm"}]}"#;
    let mut nodes = Vec::new();
    explode_ss_conf(ss_cfg, &mut nodes);
    assert_eq!(nodes[0].remark, "9.9.9.9:8388");

    let libev = r#"{"local_address":"127.0.0.1","local_port":1080,"server":"s.test","server_port":443,"password":"secret","method":"aes-256-cfb","protocol":"auth_sha1_v4","obfs":"tls1.2_ticket_auth"}"#;
    nodes.clear();
    explode_ssr_conf(libev, &mut nodes);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].proxy_type, ProxyType::ShadowsocksR);
    assert_eq!(nodes[0].password, "secret");

    let android = r#"[{"proxy_apps":{"enabled":false},"server":"a.test","server_port":8388,"password":"p","method":"aes-128-gcm"}]"#;
    nodes.clear();
    explode_ss_android(android, &mut nodes);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].remark, "a.test:8388");

    let sstap = r#"{"idInUse":0,"configs":[{"type":5,"group":"G","server":"k.test","server_port":1080,"username":"u","password":"p"},{"type":6,"group":"G","server":"s.test","server_port":8388,"method":"aes-256-gcm","protocol":"origin","obfs":"plain","password":"pw"}]}"#;
    nodes.clear();
    explode_sstap(sstap, &mut nodes);
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].proxy_type, ProxyType::SOCKS5);
    assert_eq!(nodes[1].proxy_type, ProxyType::Shadowsocks);
}

#[test]
fn ssr_ipv6_and_vmess_quan_oob_guard_and_conf() {
    let mut node = Proxy::default();
    let ssr_raw = format!("2001:db8::1:8443:origin:aes-256-gcm:plain:{}", url_safe_base64_encode("pw"));
    explode_ssr(&format!("ssr://{}", url_safe_base64_encode(&ssr_raw)), &mut node);
    assert_eq!(node.proxy_type, ProxyType::Shadowsocks);
    assert_eq!(node.hostname, "2001:db8::1");

    // Malformed Quan line with fewer than 6 comma fields must not panic.
    let mut quan_node = Proxy::default();
    explode_quan("Bad = vmess", &mut quan_node);
    assert_eq!(quan_node.proxy_type, ProxyType::Unknown);

    let v1_json = r#"{"v":"1","ps":"V1","add":"v1.test","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","host":"h.test;/ws","tls":"tls"}"#;
    explode_vmess(&format!("vmess://{}", url_safe_base64_encode(v1_json)), &mut node);
    assert_eq!(node.host, "h.test");
    assert_eq!(node.path, "/ws");

    let outbound = r#"{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"ob.test","port":443,"users":[{"id":"uid","alterId":2,"security":"auto"}]}]},"StreamSettings":{"network":"ws","security":"tls","WSSettings":{"path":"/p","headers":{"Host":"cdn.test"}}}}]}"#;
    let mut nodes = Vec::new();
    explode_vmess_conf(outbound, &mut nodes);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].group, V2RAY_DEFAULT_GROUP);
    assert_eq!(nodes[0].path, "/p");
    assert_eq!(nodes[0].host, "cdn.test");
}

#[test]
fn hysteria2_http_sub_netch_trojan_socks_anytls() {
    let mut node = Proxy::default();
    explode_hysteria2("https://evil.test/?hy2://pw@h.test:443", &mut node);
    assert_eq!(node.proxy_type, ProxyType::Unknown);

    explode_hysteria2("hy2://pw@h.test:443/?alpn=h3%2Ch2&sni=s.test&up=50&down=100", &mut node);
    assert_eq!(node.proxy_type, ProxyType::Hysteria2);
    assert_eq!(node.group, HYSTERIA2_DEFAULT_GROUP);
    assert_eq!(node.alpn, vec!["h3", "h2"]);
    assert_eq!(node.ports, "");
    assert_eq!(node.up_speed, 50);
    assert_eq!(node.down_speed, 100);

    explode_hysteria2("hysteria2://h.test:443?password=qp&mport=20000-30000", &mut node);
    assert_eq!(node.password, "qp");
    assert_eq!(node.ports, "20000-30000");

    let mut data_node = Proxy::default();
    explode_http_sub("data:text/plain;base64,YWJj", &mut data_node);
    assert_eq!(data_node.proxy_type, ProxyType::Unknown);
    assert!(!explode("data:text/plain;base64,YWJj", &mut data_node));

    explode_http_sub(&format!("https://{}?remarks=H", url_safe_base64_encode("u:p@h.test:443")), &mut node);
    assert_eq!(node.proxy_type, ProxyType::HTTPS);
    assert_eq!(node.username, "u");

    explode_http("https://t.me/https?server=h.test&port=8443", &mut node);
    assert_eq!(node.proxy_type, ProxyType::HTTPS);

    explode_socks(&format!("socks://{}#S", url_safe_base64_encode("1.2.3.4:1080")), &mut node);
    assert_eq!(node.proxy_type, ProxyType::SOCKS5);

    explode_trojan("trojan://pw@t.test:443?peer=p.test&ws=1&wspath=/w&allowInsecure=1", &mut node);
    assert_eq!(node.host, "p.test");
    assert_eq!(node.path, "/w");
    assert_eq!(node.allow_insecure, TriBool::True);

    let netch_json = r#"{"Type":"Snell","Hostname":"sn.test","Port":9000,"Password":"pk","OBFS":"tls","SnellVersion":3}"#;
    explode_netch(&format!("Netch://{}", base64_encode(netch_json)), &mut node);
    assert_eq!(node.proxy_type, ProxyType::Snell);
    assert_eq!(node.snell_version, 3);

    explode_anytls("anytls://pw@a.test:443?sni=a.test&udp=1&insecure=0#Any", &mut node);
    assert_eq!(node.proxy_type, ProxyType::AnyTLS);
    assert_eq!(node.udp, TriBool::True);
    assert_eq!(node.allow_insecure, TriBool::False);
}

#[test]
fn clash_block_extraction_is_linear() {
    let yaml = format!("port: 7890\nproxies:\n{}\nproxy-groups:\n  - name: G\n", "  - name: n\n".repeat(200));
    let block = extract_clash_proxy_block(&yaml).expect("block");
    assert!(block.starts_with("proxies:\n"));
    assert!(!block.contains("proxy-groups:"));
}

#[test]
fn info_parsers_handle_edge_cases_and_post_2038() {
    let hdr = "Date: Wed\r\nsubscription-userinfo: upload=10; download=20; total=100;\r\n";
    assert_eq!(get_sub_info_from_header(hdr), "upload=10; download=20; total=100;");

    let make_node = |r: &str| Proxy {
        remark: r.to_string(),
        ..Proxy::default()
    };
    let stream_rules = [RegexMatchConfig::from_ini("^rem:(.*?) left:(.*)$|total=$1&left=$2", '|')];
    let time_rules = [RegexMatchConfig::from_ini("^exp:(.*)$|$1", '|')];

    // 0% and 100% must not divide by zero or produce NaN/inf.
    let zero_pct = get_sub_info_from_nodes(&[make_node("rem:0% left:10GB")], &stream_rules, &[]);
    assert_eq!(zero_pct, "upload=0; download=0; total=0;");
    let used_rules = [RegexMatchConfig::from_ini("^rem:(.*?) used:(.*)$|total=$1&used=$2", '|')];
    let full_pct = get_sub_info_from_nodes(&[make_node("rem:100% used:5GB")], &used_rules, &[]);
    assert!(full_pct.contains("total=0;"));

    let normal = get_sub_info_from_nodes(
        &[make_node("rem:100GB left:20GB"), make_node("exp:2050:01:02:03:04:05")],
        &stream_rules,
        &time_rules,
    );
    assert!(normal.contains("expire="));
    let msg = sub_info_to_message(&normal);
    assert!(msg.contains("80.00 GB"));
    assert!(msg.contains("100.00 GB"));
    assert!(msg.contains("2050-01-02"));

    assert_eq!(get_sub_info_from_ssd("ssd:"), "");
    assert_eq!(sub_info_to_message(""), "Not Available");
}
