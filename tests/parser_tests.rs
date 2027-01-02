//! Integration tests for URI, JSON, SSD, Clash, Surge, QuanX, and info parsers.

use std::path::PathBuf;

use subconverter_rs::model::{Proxy, ProxyType, RegexMatchConfig};
use subconverter_rs::parser::clash::explode_clash;
use subconverter_rs::parser::info::{
    get_sub_info_from_header, get_sub_info_from_nodes, get_sub_info_from_ssd, sub_info_to_message,
};
use subconverter_rs::parser::ss_ssr::{
    explode_ss, explode_ss_android, explode_ss_conf, explode_ssd, explode_ssr, explode_ssr_conf,
    explode_sstap,
};
use subconverter_rs::parser::surge_quanx::explode_surge;
use subconverter_rs::parser::trojan_misc::{
    explode_anytls, explode_http_sub, explode_hysteria2, explode_netch, explode_netch_conf,
};
use subconverter_rs::parser::vmess::{
    explode_kitsunebi, explode_quan, explode_shadowrocket, explode_std_vmess, explode_vmess,
    explode_vmess_conf,
};
use subconverter_rs::parser::{explode, explode_conf, explode_conf_content, explode_sub};
use subconverter_rs::utils::base64::base64_encode;
use subconverter_rs::utils::TriBool;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

fn read_fixture(name: &str) -> String {
    std::fs::read_to_string(fixture_path(name)).expect("fixture should be readable")
}

#[test]
fn uri_all_protocols_fixture_parses() {
    let content = read_fixture("sub_all_protocols_uri.txt");
    let mut nodes = Vec::new();
    explode_sub(&content, &mut nodes);
    assert_eq!(nodes.len(), 17);

    let types: Vec<ProxyType> = nodes.iter().map(|n| n.proxy_type).collect();
    assert!(types.contains(&ProxyType::Shadowsocks));
    assert!(types.contains(&ProxyType::ShadowsocksR));
    assert!(types.contains(&ProxyType::VMess));
    assert!(types.contains(&ProxyType::Trojan));
    assert!(types.contains(&ProxyType::SOCKS5));
    assert!(types.contains(&ProxyType::HTTP));
    assert!(types.contains(&ProxyType::Hysteria2));
    assert!(types.contains(&ProxyType::AnyTLS));

    // Second SSR line uses plain/origin with SS cipher -> upgraded to SS.
    assert_eq!(nodes[3].proxy_type, ProxyType::ShadowsocksR);
    assert_eq!(nodes[4].proxy_type, ProxyType::Shadowsocks);
    assert_eq!(nodes[4].hostname, "ssr2.example.com");

    // Base64 variant should parse identically.
    let b64 = read_fixture("sub_all_protocols_b64.txt");
    let mut b64_nodes = Vec::new();
    explode_sub(&b64, &mut b64_nodes);
    assert!(!b64_nodes.is_empty());
}

#[test]
fn uri_ss_ssr_vmess_variants_and_regressions() {
    let mut node = Proxy::default();

    // SS plugin without ';' must yield empty plugin_option (no npos+1 wraparound).
    explode_ss(
        "ss://YWVzLTI1Ni1nY206cGFzcw@1.2.3.4:8388/?plugin=obfs-local#NoOpts",
        &mut node,
    );
    assert_eq!(node.proxy_type, ProxyType::Shadowsocks);
    assert_eq!((node.plugin.as_str(), node.plugin_option.as_str()), ("obfs-local", ""));

    // SSR plain/origin with valid SS cipher upgrades to Shadowsocks.
    let ssr_raw = format!(
        "ssr.example.com:8388:origin:aes-256-gcm:plain:{}/?remarks={}&group={}",
        base64_encode("pw123"), base64_encode("Upgraded"), base64_encode("Grp")
    );
    node = Proxy::default();
    explode_ssr(&format!("ssr://{}", base64_encode(&ssr_raw)), &mut node);
    assert_eq!((node.proxy_type, node.remark.as_str(), node.group.as_str()), (ProxyType::Shadowsocks, "Upgraded", "Grp"));

    // VMess V2RayN v1 (host;path), v2, Shadowrocket, Std, Kitsunebi, Quan.
    let v1_json = r#"{"v":"1","ps":"V1","add":"v1.test","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","type":"none","host":"cdn.test;/v1","tls":"tls"}"#;
    node = Proxy::default();
    explode_vmess(&format!("vmess://{}", base64_encode(v1_json)), &mut node);
    assert_eq!((node.proxy_type, node.host.as_str(), node.path.as_str(), node.tls_secure), (ProxyType::VMess, "cdn.test", "/v1", true));

    node = Proxy::default();
    explode_shadowrocket(&format!("vmess://{}?remarks=SR&obfs=websocket&obfsParam=h.test&path=/ws&tls=1", base64_encode("auto:11111111-2222-3333-4444-555555555555@sr.test:443")), &mut node);
    assert_eq!((node.remark.as_str(), node.transfer_protocol.as_str()), ("SR", "ws"));

    node = Proxy::default();
    explode_std_vmess("vmess://ws+tls:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee-2@std.test:443/?host=h.test&path=/p#Std", &mut node);
    assert_eq!((node.alter_id, node.remark.as_str()), (2, "Std"));

    node = Proxy::default();
    explode_kitsunebi("vmess1://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@k.test:443/kpath?network=ws&tls=true&ws.host=hk.test#Kit", &mut node);
    assert_eq!((node.path.as_str(), node.host.as_str()), ("/kpath", "hk.test"));

    node = Proxy::default();
    explode_quan("Q1 = vmess, q.test, 443, aes-128-gcm, \"uuid1\", over-tls=true, obfs=ws, obfs-path=\"/q\", obfs-header=\"Host: qh.test[r][n]Edge: qe.test\"", &mut node);
    assert_eq!((node.proxy_type, node.hostname.as_str(), node.path.as_str()), (ProxyType::VMess, "q.test", "/q"));

    // Regression: explodeQuan short input must not panic or populate node.
    node = Proxy::default();
    explode_quan("only_one_field", &mut node);
    assert_eq!(node.proxy_type, ProxyType::Unknown);
    explode_quan("a = vmess, host_only", &mut node);
    assert_eq!(node.proxy_type, ProxyType::Unknown);
}

#[test]
fn uri_http_https_tg_netch_hy2_anytls_edge_cases() {
    let mut node = Proxy::default();
    assert!(explode(&format!("http://{}?remarks=PlainHTTP", base64_encode("u:p@h.test:8080")), &mut node));
    assert_eq!((node.proxy_type, node.username.as_str(), node.password.as_str()), (ProxyType::HTTP, "u", "p"));
    assert!(explode(&format!("https://{}?remarks=TlsHTTP", base64_encode("su:sp@hs.test:8443")), &mut node));
    assert_eq!(node.proxy_type, ProxyType::HTTPS);

    node = Proxy::default();
    explode_http_sub("data:text/plain,not-a-url", &mut node);
    assert_eq!(node.proxy_type, ProxyType::Unknown);

    assert!(explode("tg://http?server=th.test&port=8080&user=tu&pass=tp&remarks=TGHTTP", &mut node));
    assert_eq!(node.proxy_type, ProxyType::HTTP);
    assert!(explode("https://t.me/socks?server=ts.test&port=1080&user=u&pass=p&remarks=TGSK", &mut node));
    assert_eq!(node.proxy_type, ProxyType::SOCKS5);

    let netch_json = r#"{"Type":"Snell","Remark":"NS","Hostname":"sn.test","Port":9000,"Password":"psk","OBFS":"http","Host":"bing.com","SnellVersion":3}"#;
    node = Proxy::default();
    explode_netch(&format!("Netch://{}", base64_encode(netch_json)), &mut node);
    assert_eq!((node.proxy_type, node.snell_version), (ProxyType::Snell, 3));

    // Hysteria2: must start with scheme, preserve alpn, and NOT leak port into ports.
    node = Proxy::default();
    explode_hysteria2("prefix hy2://pw@h.test:443#Bad", &mut node);
    assert_eq!(node.proxy_type, ProxyType::Unknown);
    node = Proxy::default();
    explode_hysteria2("hy2://pw@h.test:443?alpn=h3%2Ch3-29&up=20&down=100&sni=s.test#HY2", &mut node);
    assert_eq!((node.proxy_type, node.ports.as_str(), node.up_speed, node.down_speed), (ProxyType::Hysteria2, "", 20, 100));
    assert_eq!(node.alpn, vec!["h3", "h3-29"]);

    node = Proxy::default();
    explode_anytls("anytls://apw@a.test:443?sni=a.test&udp=1&insecure=1#AT", &mut node);
    assert_eq!((node.proxy_type, node.udp, node.allow_insecure), (ProxyType::AnyTLS, TriBool::True, TriBool::True));
}

#[test]
fn json_configs_and_regressions() {
    let mut nodes = Vec::new();
    explode_conf_content(&read_fixture("sub_sip008.json"), &mut nodes);
    assert_eq!((nodes.len(), nodes[1].plugin.as_str()), (2, "obfs-local"));

    // Regression: empty remarks falls back to server:port (not ":port").
    let mut no_remark = Vec::new();
    explode_ss_conf(r#"{"version":1,"servers":[{"server":"srv.test","server_port":8388,"password":"pw","method":"aes-256-gcm"}]}"#, &mut no_remark);
    assert_eq!(no_remark[0].remark, "srv.test:8388");

    let mut ssr_nodes = Vec::new();
    explode_ssr_conf(r#"{"configs":[{"server":"s1.test","server_port":8443,"password":"p","method":"aes-256-cfb","protocol":"auth_aes128_md5","protocolparam":"1:a","obfs":"tls1.2_ticket_auth","obfsparam":"b.com"}]}"#, &mut ssr_nodes);
    assert_eq!(ssr_nodes[0].proxy_type, ProxyType::ShadowsocksR);
    let mut libev = Vec::new();
    explode_conf_content(r#"{"local_address":"127.0.0.1","local_port":1080,"server":"lev.test","server_port":8388,"password":"secret","method":"aes-256-gcm","protocol":"origin","obfs":"plain"}"#, &mut libev);
    assert_eq!((libev[0].proxy_type, libev[0].password.as_str()), (ProxyType::Shadowsocks, "secret"));

    let mut v2 = Vec::new();
    explode_vmess_conf(r#"{"subItem":[{"id":"sub1","remarks":"MySub"}],"vmess":[{"configType":1,"subid":"sub1","address":"v.test","port":443,"id":"uuid","alterId":0,"network":"ws","security":"auto","streamSecurity":"tls","remarks":"VN"}]}"#, &mut v2);
    assert_eq!(v2[0].group, "MySub");
    let mut out_nodes = Vec::new();
    explode_conf_content(r#"{"outbounds":[{"protocol":"vmess","settings":{"vnext":[{"address":"ob.test","port":443,"users":[{"id":"u","alterId":0,"security":"auto"}]}]},"streamSettings":{"network":"ws","security":"tls","wsSettings":{"path":"/ob","headers":{"Host":"ob.test"}}}}]}"#, &mut out_nodes);
    assert_eq!(out_nodes[0].path, "/ob");

    let mut android = Vec::new();
    explode_ss_android(r#"[{"server":"a.test","server_port":8388,"password":"p","method":"aes-128-gcm","proxy_apps":{}}]"#, &mut android);
    assert_eq!(android.len(), 1);
    let mut sstap = Vec::new();
    explode_sstap(r#"{"idInUse":1,"configs":[{"type":5,"server":"sk.test","server_port":1080},{"type":6,"server":"ss.test","server_port":8388,"method":"aes-256-gcm","protocol":"origin","obfs":"plain","password":"pw"}]}"#, &mut sstap);
    assert_eq!((sstap.len(), sstap[0].proxy_type, sstap[1].proxy_type), (2, ProxyType::SOCKS5, ProxyType::Shadowsocks));
    let mut netch = Vec::new();
    explode_netch_conf(r#"{"ModeFileNameType":0,"Server":[{"Type":"SS","Hostname":"n.test","Port":8388,"Password":"pw","EncryptMethod":"aes-256-gcm"}]}"#, &mut netch);
    assert_eq!(netch.len(), 1);
}

#[test]
fn ssd_and_fresh_remarks_regression() {
    let ssd = read_fixture("sub_ssd.txt");
    let mut nodes = Vec::new();
    explode_sub(&ssd, &mut nodes);
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].remark, "HK SSD 01");
    assert_eq!(nodes[1].plugin, "simple-obfs");

    // Regression: second server without remarks must NOT inherit first server's remarks.
    let json = r#"{"airport":"A","port":8388,"encryption":"aes-256-gcm","password":"p","servers":[{"server":"1.1.1.1","remarks":"First"},{"server":"2.2.2.2"}]}"#;
    let mut fresh = Vec::new();
    explode_ssd(&format!("ssd://{}", base64_encode(json)), &mut fresh);
    assert_eq!(fresh.len(), 2);
    assert_eq!(fresh[0].remark, "First");
    assert_ne!(fresh[1].remark, "First");
}

#[test]
fn clash_surge_quanx_and_bench_1000_nodes() {
    // Clash fixture + no cross-node leak regression (Snell psk / plugin / path).
    let clash = read_fixture("sub_clash.yaml");
    let mut clash_nodes = Vec::new();
    explode_sub(&clash, &mut clash_nodes);
    assert_eq!(clash_nodes.len(), 13);
    assert!(clash_nodes.iter().any(|n| n.proxy_type == ProxyType::WireGuard));
    assert!(clash_nodes.iter().any(|n| n.proxy_type == ProxyType::Hysteria));
    assert!(clash_nodes.iter().any(|n| n.proxy_type == ProxyType::Hysteria2));
    assert!(clash_nodes.iter().any(|n| n.proxy_type == ProxyType::AnyTLS));
    assert!(clash_nodes.iter().any(|n| n.proxy_type == ProxyType::Snell));
    assert!(clash_nodes.iter().any(|n| n.proxy_type == ProxyType::HTTPS));

    let leak_yaml = r#"proxies:
  - {name: "VM", type: vmess, server: v.test, port: 443, uuid: 11111111-2222-3333-4444-555555555555, alterId: 0, cipher: auto, network: ws, ws-opts: {path: /leak, headers: {Host: leak.test}}}
  - {name: "SS1", type: ss, server: s1.test, port: 8388, cipher: aes-256-gcm, password: pw, plugin: obfs, plugin-opts: {mode: tls, host: a.test}}
  - {name: "SS2", type: ss, server: s2.test, port: 8388, cipher: aes-256-gcm, password: pw}
  - {name: "SN", type: snell, server: sn.test, port: 443, psk: snpsk, version: 3}
  - {name: "TJ", type: trojan, server: tj.test, port: 443, password: tjpw}
"#;
    let mut leak_nodes = Vec::new();
    explode_clash(leak_yaml, &mut leak_nodes);
    assert_eq!(leak_nodes.len(), 5);
    assert_eq!(leak_nodes[2].plugin_option, "");
    assert_eq!(leak_nodes[4].path, "");
    assert_eq!(leak_nodes[4].host, "");
    assert_eq!(leak_nodes[4].password, "tjpw");

    // Surge fixture + 2-field WireGuard regression.
    let surge = read_fixture("sub_surge.conf");
    let mut surge_nodes = Vec::new();
    explode_surge(&surge, &mut surge_nodes);
    assert_eq!(surge_nodes.len(), 8);
    let wg = surge_nodes
        .iter()
        .find(|n| n.proxy_type == ProxyType::WireGuard)
        .expect("wireguard parsed from 2-field line");
    assert_eq!(wg.hostname, "wg1.example.com");
    assert_eq!(wg.port, 51820);
    assert!(surge_nodes.iter().any(|n| n.proxy_type == ProxyType::AnyTLS));

    // QuanX fixture + AnyTLS.
    let mut qx_nodes = Vec::new();
    explode_surge(&read_fixture("sub_quanx.txt"), &mut qx_nodes);
    assert_eq!(qx_nodes.len(), 5);
    let mut qx_any = Vec::new();
    explode_surge(
        "anytls=at.test:443, password=apw, over-tls=true, tls-host=at.test, tls-verification=false, tag=ATQX",
        &mut qx_any,
    );
    assert_eq!(qx_any.len(), 1);
    assert_eq!(qx_any[0].proxy_type, ProxyType::AnyTLS);
    assert_eq!(qx_any[0].allow_insecure, TriBool::True);

    // 1000-node benchmark fixture + explode_conf file loader.
    let mut bench_nodes = Vec::new();
    let count = explode_conf(
        fixture_path("bench_1000_nodes.yaml").to_str().unwrap(),
        &mut bench_nodes,
    );
    assert_eq!(count, 1000);
}

#[test]
fn infoparser_header_nodes_and_post_2038_ssd() {
    let hdr = "Content-Type: text/plain\r\nSubscription-UserInfo: upload=1024; download=2048; total=4096; expire=2208988800\r\n";
    let parsed_hdr = get_sub_info_from_header(hdr);
    assert!(parsed_hdr.contains("total=4096"));
    let msg = sub_info_to_message(&parsed_hdr);
    assert!(msg.contains("Stream Used:"));
    assert_eq!(sub_info_to_message(""), "Not Available");

    let stream_rule = vec![RegexMatchConfig {
        match_pattern: r"^剩余：([0-9.]+GB)（([0-9.]+%)）$".into(),
        replace: "left=$1&total=$2".into(),
        script: String::new(),
    }];
    let used_rule = vec![RegexMatchConfig {
        match_pattern: r"^已用：([0-9.]+GB)（([0-9.]+%)）$".into(),
        replace: "used=$1&total=$2".into(),
        script: String::new(),
    }];
    let zero_node = vec![Proxy {
        remark: "剩余：1GB（0%）".into(),
        ..Proxy::default()
    }];
    assert_eq!(
        get_sub_info_from_nodes(&zero_node, &stream_rule, &[]),
        "upload=0; download=0; total=0;"
    );
    let full_node = vec![Proxy {
        remark: "已用：1GB（100%）".into(),
        ..Proxy::default()
    }];
    let full_info = get_sub_info_from_nodes(&full_node, &used_rule, &[]);
    assert!(full_info.contains("total=0;"));

    // Post-2038 expiry in SSD must remain > i32::MAX without Y2038 truncation.
    let ssd_2045 = r#"{"traffic_used":1.5,"traffic_total":10.0,"expiry":"2045-06-15 12:00:00","servers":[]}"#;
    let info = get_sub_info_from_ssd(&format!("ssd://{}", base64_encode(ssd_2045)));
    let expire_val: i64 = info
        .split("expire=")
        .nth(1)
        .unwrap()
        .trim_end_matches(';')
        .parse()
        .unwrap();
    assert!(expire_val > i32::MAX as i64);
}

#[test]
fn vless_and_snell_v4_v5_parsers_all_formats() {
    use subconverter_rs::utils::base64::url_safe_base64_encode;
    use subconverter_rs::utils::TriBool;

    let mut node = Proxy::default();
    // 1. URI: Reality + IPv6 + trailing slash + allowInsecure + whitespace.
    assert!(explode(
        "  vless://u-1@[2001:db8::1]:443/?type=tcp&security=reality&flow=xtls-rprx-vision&sni=s.test&fp=chrome&pbk=PBK&sid=01ab&allowInsecure=1#V%20Real  ",
        &mut node
    ));
    assert_eq!(node.proxy_type, ProxyType::VLESS);
    assert_eq!(node.hostname, "2001:db8::1");
    assert_eq!(node.port, 443);
    assert_eq!(node.user_id, "u-1");
    assert_eq!(node.encrypt_method, "none");
    assert_eq!(node.flow, "xtls-rprx-vision");
    assert_eq!(node.server_name, "s.test");
    assert_eq!(node.fingerprint, "chrome");
    assert_eq!(node.public_key, "PBK");
    assert_eq!(node.short_id, "01ab");
    assert!(node.tls_secure && node.allow_insecure.is_true());
    assert_eq!(node.remark, "V Real");

    // 2. URI transports: ws, grpc, http, h2, kcp, quic, insecure alias, empty UUID.
    assert!(explode("vless://@ws.test:443?type=ws&security=tls&path=%2Fws&host=h.test&insecure=0", &mut node));
    assert_eq!(node.user_id, "00000000-0000-0000-0000-000000000000");
    assert_eq!((node.path.as_str(), node.host.as_str(), node.server_name.as_str()), ("/ws", "h.test", "h.test"));
    assert!(node.allow_insecure.is_false());

    assert!(explode("vless://u@g.test:443?type=grpc&serviceName=mygrpc", &mut node));
    assert_eq!((node.transfer_protocol.as_str(), node.path.as_str()), ("grpc", "mygrpc"));
    assert!(explode("vless://u@h.test:80?type=http&path=%2Fh&host=hh.test", &mut node));
    assert_eq!((node.transfer_protocol.as_str(), node.path.as_str(), node.host.as_str()), ("http", "/h", "hh.test"));
    assert!(explode("vless://u@h2.test:443?type=h2&security=tls&path=%2F2&host=h2h.test", &mut node));
    assert_eq!((node.transfer_protocol.as_str(), node.path.as_str(), node.host.as_str()), ("h2", "/2", "h2h.test"));
    assert!(explode("vless://u@k.test:9000?type=kcp&headerType=srtp", &mut node));
    assert_eq!((node.transfer_protocol.as_str(), node.fake_type.as_str()), ("kcp", "srtp"));
    assert!(explode("vless://u@q.test:443?type=quic&headerType=utp&quicSecurity=aes-128-gcm&key=k1", &mut node));
    assert_eq!((node.fake_type.as_str(), node.quic_secure.as_str(), node.quic_secret.as_str()), ("utp", "aes-128-gcm", "k1"));

    // Invalid URIs must be rejected cleanly.
    for bad in [
        "vless://no-at-sign:443",
        "vless://u@[2001:db8::1:443",
        "vless://u@host:0",
        "vless://u@host:70000",
        "vless://u@host:abc",
    ] {
        assert!(!explode(bad, &mut node), "should reject {bad}");
    }

    // 3. Xray multi-outbound JSON (mixed vmess + vless + freedom, scalar & array tcpSettings, IPv6).
    let xray = r#"{"outbounds":[
        {"protocol":"freedom"},
        {"protocol":"vmess","settings":{"vnext":[{"address":"[2001:db8::2]","port":443,"users":[{"id":"vm1","alterId":0,"security":"auto"}]}]},"streamSettings":{"network":"tcp","tcpSettings":{"header":{"type":"http","request":{"path":["/vm"],"headers":{"Host":["vm.h"]}}}}}},
        {"protocol":"vless","settings":{"vnext":[{"address":"v1.test","port":443,"users":[{"id":"vl1","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","tcpSettings":{"header":{"type":"http","request":{"path":"/vl","headers":{"Host":"vl.h"}}}},"realitySettings":{"serverName":"sni.test","fingerprint":"chrome","publicKey":"pk1","shortId":"ab12"}}},
        {"protocol":"vless","settings":{"vnext":[{"address":"v2.test","port":443,"users":[{"id":"vl2"}]}]},"streamSettings":{"network":"grpc","security":"xtls","grpcSettings":{"serviceName":"grpc1"},"xtlsSettings":{"serverName":"xsni","fingerprint":"firefox"}}}
    ]}"#;
    let mut mixed = Vec::new();
    explode_conf_content(xray, &mut mixed);
    assert_eq!(mixed.len(), 3);
    assert_eq!((mixed[0].proxy_type, mixed[0].hostname.as_str(), mixed[0].path.as_str(), mixed[0].host.as_str()), (ProxyType::VMess, "2001:db8::2", "/vm", "vm.h"));
    assert_eq!((mixed[1].proxy_type, mixed[1].flow.as_str(), mixed[1].public_key.as_str(), mixed[1].short_id.as_str(), mixed[1].path.as_str(), mixed[1].host.as_str()), (ProxyType::VLESS, "xtls-rprx-vision", "pk1", "ab12", "/vl", "vl.h"));
    assert_eq!((mixed[2].proxy_type, mixed[2].path.as_str(), mixed[2].server_name.as_str(), mixed[2].fingerprint.as_str()), (ProxyType::VLESS, "grpc1", "xsni", "firefox"));

    // 4. Clash YAML VLESS (all transports + Reality) and Snell v4/v5.
    let clash = r#"
proxies:
  - {name: "VL-R", type: vless, server: r.test, port: 443, uuid: u-r, flow: xtls-rprx-vision, tls: true, servername: sni.r, client-fingerprint: chrome, reality-opts: {public-key: pk-r, short-id: "0123"}}
  - {name: "VL-WS", type: vless, server: ws.test, port: 443, uuid: u-w, tls: true, network: ws, ws-opts: {path: /w, headers: {Host: h.w}}}
  - {name: "VL-H2", type: vless, server: h2.test, port: 443, uuid: u-2, tls: true, network: h2, h2-opts: {path: /2, host: [h.2]}}
  - {name: "VL-HTTP", type: vless, server: ht.test, port: 80, uuid: u-h, network: http, http-opts: {path: [/h], headers: {Host: [h.h]}}}
  - {name: "SN4", type: snell, server: sn.test, port: 6160, psk: "12345", version: 4, reuse: true, obfs-opts: {mode: http, host: o.h, uri: /ping}}
"#;
    let mut cn = Vec::new();
    explode_clash(clash, &mut cn);
    assert_eq!(cn.len(), 5);
    assert_eq!((cn[0].proxy_type, cn[0].public_key.as_str(), cn[0].short_id.as_str()), (ProxyType::VLESS, "pk-r", "0123"));
    assert_eq!((cn[1].path.as_str(), cn[1].host.as_str()), ("/w", "h.w"));
    assert_eq!((cn[2].path.as_str(), cn[2].host.as_str()), ("/2", "h.2"));
    assert_eq!((cn[3].path.as_str(), cn[3].host.as_str()), ("/h", "h.h"));
    assert_eq!((cn[4].snell_version, cn[4].snell_reuse, cn[4].obfs_uri.as_str()), (4, TriBool::True, "/ping"));

    // 5. Base64 Surge 6 VLESS (quoted ws-headers) + Snell v4/v5 (PSK/URI with `=`).
    let surge_txt = "VWS = vless, vws.test, 443, username=u-sw, tls=true, ws=true, ws-path=/sp, ws-headers=\"Host: quoted.host|X-A:1\", skip-cert-verify=true\nSN5 = snell, s5.test, 6160, psk=ab=cd=, obfs=http, obfs-host=h.s, obfs-uri=/p?k=v, version=5, reuse=false\n";
    let mut b64_surge = Vec::new();
    explode_sub(&url_safe_base64_encode(surge_txt), &mut b64_surge);
    assert_eq!(b64_surge.len(), 2);
    assert_eq!((b64_surge[0].proxy_type, b64_surge[0].host.as_str(), b64_surge[0].allow_insecure), (ProxyType::VLESS, "quoted.host", TriBool::True));
    assert_eq!((b64_surge[1].password.as_str(), b64_surge[1].obfs_uri.as_str(), b64_surge[1].snell_version, b64_surge[1].snell_reuse), ("ab=cd=", "/p?k=v", 5, TriBool::False));

    // 6. Netch Snell v4/v5 fields.
    let netch_sn = r#"{"Type":"Snell","Hostname":"sn.test","Port":9000,"Password":"pk","OBFS":"http","Host":"o.h","OBFSUri":"/n","SnellVersion":4,"SnellReuse":true}"#;
    explode_netch(&format!("Netch://{}", url_safe_base64_encode(netch_sn)), &mut node);
    assert_eq!((node.snell_version, node.snell_reuse, node.obfs_uri.as_str()), (4, TriBool::True, "/n"));

    // 7. VLESS httpupgrade URI and Surge 6 (both parameter orders).
    assert!(explode("vless://11111111-2222-3333-4444-555555555555@hu.test:443?type=httpupgrade&security=tls&path=%2Fup&host=cdn.hu.test#HU", &mut node));
    assert_eq!((node.proxy_type, node.transfer_protocol.as_str(), node.path.as_str(), node.host.as_str()), (ProxyType::VLESS, "httpupgrade", "/up", "cdn.hu.test"));
    let hu_surge = "HU1 = vless, hu.test, 443, username=u-1, tls=true, ws=true, ws-http-upgrade=true, ws-path=/up1, ws-headers=Host:h1.test\nHU2 = vless, hu.test, 443, username=u-2, tls=true, ws-http-upgrade=true, ws=true, ws-path=/up2\n";
    let mut hu_nodes = Vec::new();
    explode_sub(hu_surge, &mut hu_nodes);
    assert_eq!(hu_nodes.len(), 2);
    assert_eq!((hu_nodes[0].transfer_protocol.as_str(), hu_nodes[0].path.as_str(), hu_nodes[0].host.as_str()), ("httpupgrade", "/up1", "h1.test"));
    assert_eq!((hu_nodes[1].transfer_protocol.as_str(), hu_nodes[1].path.as_str()), ("httpupgrade", "/up2"));

    // 8. Clash YAML VLESS httpupgrade (Mihomo ws-opts flag + third-party network: httpupgrade)
    //    and Xray JSON httpupgradeSettings + tlsSettings/xtlsSettings allowInsecure.
    let clash_hu = r#"
proxies:
  - {name: "VL-HU-MIHOMO", type: vless, server: hu1.test, port: 443, uuid: u-1, tls: true, network: ws, ws-opts: {path: /mhu, headers: {Host: h1.test}, v2ray-http-upgrade: true}}
  - {name: "VL-HU-WSOPTS", type: vless, server: hu2.test, port: 443, uuid: u-2, tls: true, network: httpupgrade, ws-opts: {path: /whu, headers: {Host: h2.test}}}
  - {name: "VL-HU-OPTS", type: vless, server: hu3.test, port: 443, uuid: u-3, tls: true, network: httpupgrade, httpupgrade-opts: {path: /ohu, host: h3.test}}
"#;
    let mut cn_hu = Vec::new();
    explode_clash(clash_hu, &mut cn_hu);
    assert_eq!(cn_hu.len(), 3);
    assert_eq!((cn_hu[0].transfer_protocol.as_str(), cn_hu[0].path.as_str(), cn_hu[0].host.as_str()), ("httpupgrade", "/mhu", "h1.test"));
    assert_eq!((cn_hu[1].transfer_protocol.as_str(), cn_hu[1].path.as_str(), cn_hu[1].host.as_str()), ("httpupgrade", "/whu", "h2.test"));
    assert_eq!((cn_hu[2].transfer_protocol.as_str(), cn_hu[2].path.as_str(), cn_hu[2].host.as_str()), ("httpupgrade", "/ohu", "h3.test"));

    let xray_hu = r#"{"outbounds":[
        {"protocol":"vless","settings":{"vnext":[{"address":"x1.test","port":443,"users":[{"id":"u1"}]}]},"streamSettings":{"network":"httpupgrade","security":"tls","httpupgradeSettings":{"path":"/xh1","host":"hx1.test"},"tlsSettings":{"serverName":"s1.test","allowInsecure":true}}},
        {"protocol":"vless","settings":{"vnext":[{"address":"x2.test","port":443,"users":[{"id":"u2"}]}]},"streamSettings":{"network":"httpupgrade","security":"tls","httpupgradeSettings":{"path":"/xh2","headers":{"Host":"hx2.test"}},"tlsSettings":{"serverName":"s2.test","allowInsecure":false}}},
        {"protocol":"vless","settings":{"vnext":[{"address":"x3.test","port":443,"users":[{"id":"u3"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"s3.test"}}},
        {"protocol":"vless","settings":{"vnext":[{"address":"x4.test","port":443,"users":[{"id":"u4"}]}]},"streamSettings":{"network":"tcp","security":"xtls","xtlsSettings":{"serverName":"s4.test","allowInsecure":true}}}
    ]}"#;
    let mut xnodes = Vec::new();
    explode_conf_content(xray_hu, &mut xnodes);
    assert_eq!(xnodes.len(), 4);
    assert_eq!((xnodes[0].transfer_protocol.as_str(), xnodes[0].path.as_str(), xnodes[0].host.as_str(), xnodes[0].allow_insecure), ("httpupgrade", "/xh1", "hx1.test", TriBool::True));
    assert_eq!((xnodes[1].transfer_protocol.as_str(), xnodes[1].path.as_str(), xnodes[1].host.as_str(), xnodes[1].allow_insecure), ("httpupgrade", "/xh2", "hx2.test", TriBool::False));
    assert_eq!(xnodes[2].allow_insecure, TriBool::Undef);
    assert_eq!(xnodes[3].allow_insecure, TriBool::True);
}

#[test]
fn snell_v6_parsers_all_formats() {
    use subconverter_rs::utils::base64::url_safe_base64_encode;
    use subconverter_rs::utils::TriBool;

    // 1. Surge/Surfboard lines (quoted PSK/mode/version/userkey/underlying-proxy, UTF-8 PSK, unquoted literal quotes).
    let surge_txt = concat!(
        "S6D = snell, s6d.test, 6160, psk=\"test\\\"key,udp=false,part\\\\\", version=\"6\", mode=\"default\", reuse=true, userkey=\"u,k\", underlying-proxy=\"Entry, Group\"\n",
        "S6U = snell, s6u.test, 6161, psk=测试密码, version=6, mode=unshaped, reuse=false\n",
        "S6R = snell, s6r.test, 6162, psk=raw-mode-psk-123, version=6, mode=unsafe-raw\n",
        "S6Q = snell, s6q.test, 6163, psk=abc\"def123456, version=6, mode=unshaped\n",
        "SSQ = ss, ssq.test, 8388, encrypt-method=aes-256-gcm, password=ab\"cd, tfo=true, udp-relay=true\n",
        "shadowsocks=qxq.test:8388, method=aes-256-gcm, password=ab\"cd, udp-relay=true, tag=QX-Q\n",
        "SBad = snell, sbad.test, 6164, psk=123456789012, version=abc\n",
        "SZero = snell, szero.test, 6165, psk=123456789012, version=0\n",
    );
    let mut b64_surge = Vec::new();
    explode_sub(&url_safe_base64_encode(surge_txt), &mut b64_surge);
    // Malformed `version` lines (SBad / SZero) are dropped at parse time.
    assert_eq!(b64_surge.len(), 6);
    assert_eq!(b64_surge[0].password, "test\"key,udp=false,part\\");
    assert_eq!((b64_surge[0].snell_version, b64_surge[0].snell_mode.as_str(), b64_surge[0].snell_reuse), (6, "default", TriBool::True));
    assert_eq!((b64_surge[0].snell_userkey.as_str(), b64_surge[0].underlying_proxy.as_str()), ("u,k", "Entry, Group"));
    assert_eq!((b64_surge[1].password.as_str(), b64_surge[1].snell_mode.as_str(), b64_surge[1].snell_reuse), ("测试密码", "unshaped", TriBool::False));
    assert_eq!((b64_surge[2].snell_mode.as_str(), b64_surge[2].snell_reuse), ("unsafe-raw", TriBool::Undef));
    assert_eq!((b64_surge[3].password.as_str(), b64_surge[3].snell_version, b64_surge[3].snell_mode.as_str()), ("abc\"def123456", 6, "unshaped"));
    assert_eq!((b64_surge[4].password.as_str(), b64_surge[4].tcp_fast_open, b64_surge[4].udp), ("ab\"cd", TriBool::True, TriBool::True));
    assert_eq!((b64_surge[5].password.as_str(), b64_surge[5].remark.as_str(), b64_surge[5].udp), ("ab\"cd", "QX-Q", TriBool::True));
    assert!(b64_surge.iter().all(|n| !n.remark.starts_with("SBad") && !n.remark.starts_with("SZero")));

    // 2. Clash/Mihomo YAML (version 6, mode, userkey, reuse, udp, fast-open/tfo, all-digit psk/userkey, malformed versions dropped).
    let clash = r#"
proxies:
  - {name: "SN6-FO", type: snell, server: s6.test, port: 6160, psk: "123456789012", userkey: "987654", version: 6, mode: " UNSHAPED ", reuse: true, udp: true, fast-open: true}
  - {name: "SN6-TFO", type: snell, server: s6b.test, port: 6161, psk: 1234567890123, version: 6, mode: unsafe-raw, tfo: true}
  - {name: "SN-BadVer", type: snell, server: s6c.test, port: 6162, psk: "123456789012", version: -1}
  - {name: "SN-StrVer", type: snell, server: s6d.test, port: 6163, psk: "123456789012", version: "bad"}
  - {name: "SN-Overflow", type: snell, server: s6e.test, port: 6164, psk: "123456789012", version: 70000}
  - {name: "SN-Float", type: snell, server: s6f.test, port: 6165, psk: "123456789012", version: 6.5}
  - {name: "SN-NoVer", type: snell, server: s6g.test, port: 6166, psk: "123456789012"}
"#;
    let mut cn = Vec::new();
    explode_clash(clash, &mut cn);
    assert_eq!(cn.len(), 3);
    assert_eq!((cn[0].password.as_str(), cn[0].snell_userkey.as_str(), cn[0].snell_version, cn[0].snell_mode.as_str()), ("123456789012", "987654", 6, "UNSHAPED"));
    assert_eq!((cn[0].snell_reuse, cn[0].udp, cn[0].tcp_fast_open), (TriBool::True, TriBool::True, TriBool::True));
    assert_eq!((cn[1].password.as_str(), cn[1].snell_mode.as_str(), cn[1].tcp_fast_open), ("1234567890123", "unsafe-raw", TriBool::True));
    assert_eq!((cn[2].remark.as_str(), cn[2].snell_version), ("SN-NoVer", 0));

    // 3. snell:// URI (IPv4/IPv6, literal '+', '?' in query, '#' in fragment, Potatso default v4, explode_sub).
    let mut node = Proxy::default();
    assert!(explode(
        "snell://my%20psk%2B12345@[2001:db8::6]:6160/?version=6&mode=unshaped&reuse=true&userkey=uk%3D1&udp=1&tfo=1&group=MyGrp#Snell%20v6",
        &mut node
    ));
    assert_eq!(node.proxy_type, ProxyType::Snell);
    assert_eq!((node.hostname.as_str(), node.port, node.password.as_str()), ("2001:db8::6", 6160, "my psk+12345"));
    assert_eq!((node.snell_version, node.snell_mode.as_str(), node.snell_userkey.as_str(), node.group.as_str(), node.remark.as_str()), (6, "unshaped", "uk=1", "MyGrp", "Snell v6"));
    assert_eq!((node.snell_reuse, node.udp, node.tcp_fast_open), (TriBool::True, TriBool::True, TriBool::True));

    assert!(explode("snell://abc+def123456@sn6plus.test:6160?version=6#HK+1", &mut node));
    assert_eq!((node.password.as_str(), node.remark.as_str(), node.snell_version), ("abc+def123456", "HK+1", 6));

    assert!(explode("snell://v4secret@sn4.test:443?obfs=http&obfs-host=bing.com&obfs-uri=/ok?a=1&udp-relay=true&insecure=1#HK #1", &mut node));
    assert_eq!((node.snell_version, node.obfs.as_str(), node.host.as_str(), node.obfs_uri.as_str()), (4, "http", "bing.com", "/ok?a=1"));
    assert_eq!((node.udp, node.allow_insecure, node.remark.as_str()), (TriBool::True, TriBool::True, "HK #1"));

    let mut sub_plain = Vec::new();
    let snell_sub = "snell://abc+def123456@sn6a.test:6160?version=6#A\nsnell://v4default@sn4b.test:8443#B";
    explode_sub(snell_sub, &mut sub_plain);
    let mut sub_b64 = Vec::new();
    explode_sub(&url_safe_base64_encode(snell_sub), &mut sub_b64);
    assert_eq!((sub_plain.len(), sub_b64.len()), (2, 2));
    assert_eq!((sub_plain[0].password.as_str(), sub_plain[1].snell_version), ("abc+def123456", 4));
    assert_eq!((sub_b64[0].password.as_str(), sub_b64[1].snell_version), ("abc+def123456", 4));

    for bad in [
        "snell://no-at-sign:6160",
        "snell://@host:6160?version=6",
        "snell://psk123456789@host:0?version=6",
        "snell://psk123456789@host:70000?version=6",
        "snell://psk123456789@host:abc?version=6",
        "snell://psk123456789@host:6160?version=0",
        "snell://psk123456789@host:6160?version=abc",
        "snell://psk123456789@host:6160?version=99999",
    ] {
        assert!(!explode(bad, &mut node), "should reject {bad}");
    }

    // 4. Netch JSON Snell v6 fields; malformed version leaves the node unset.
    let netch_sn6 = r#"{"Type":"Snell","Hostname":"sn6.test","Port":6160,"Password":"snell-v6-password","SnellVersion":6,"SnellMode":" unshaped ","SnellUserKey":"uk-netch","SnellReuse":true}"#;
    explode_netch(&format!("Netch://{}", url_safe_base64_encode(netch_sn6)), &mut node);
    assert_eq!((node.proxy_type, node.snell_version, node.snell_mode.as_str(), node.snell_userkey.as_str(), node.snell_reuse), (ProxyType::Snell, 6, "unshaped", "uk-netch", TriBool::True));
    let netch_bad = r#"{"Type":"Snell","Hostname":"sn6.test","Port":6160,"Password":"snell-v6-password","SnellVersion":"bad"}"#;
    let mut bad_node = Proxy::default();
    explode_netch(&format!("Netch://{}", url_safe_base64_encode(netch_bad)), &mut bad_node);
    assert_eq!(bad_node.proxy_type, ProxyType::Unknown);
}

#[test]
fn snell_uri_userkey_and_surge_quoting_regressions() {
    // snell:// `userkey` and `obfs-uri` keep a literal `+` (RFC 3986, not form decoding).
    let mut node = Proxy::default();
    assert!(explode("snell://snell-v6-psk-01@uk.test:6160?version=6&userkey=a%2Bb+c#UK", &mut node));
    assert_eq!(node.snell_userkey, "a+b+c");
    assert!(explode("snell://v4secret@sn4.test:443?obfs=http&obfs-uri=/p+q#U4", &mut node));
    assert_eq!(node.obfs_uri, "/p+q");

    // Surge quoting applies to every protocol, not only Snell.
    let surge_txt = concat!(
        "[Proxy]\n",
        "SSQ = ss, ssq.test, 8388, encrypt-method=aes-128-gcm, password=\"p,q\"\n",
        // Unterminated quote must not swallow the following `sni=` field.
        "TRU = trojan, tru.test, 443, password=\"abc, sni=x.com\n",
        // Significant whitespace inside quotes survives; `key = value` spacing is canonicalized.
        "S6W = snell, s6w.test, 6160, psk=\" spaced psk 1 \", version = 6\n",
        // Not one complete quoted string: kept verbatim.
        "SSP = ss, ssp.test, 8388, encrypt-method=aes-128-gcm, password=\"ab\"cd\"\n",
        // `underlying-proxy` is parsed for every protocol (the exporter emits it for all).
        "TRP = trojan, trp.test, 443, password=pw, underlying-proxy=\"Entry, Group\"\n",
    );
    let mut nodes = Vec::new();
    explode_surge(surge_txt, &mut nodes);
    assert_eq!(nodes.len(), 5);
    assert_eq!(nodes[0].password, "p,q");
    assert_eq!((nodes[1].password.as_str(), nodes[1].host.as_str()), ("\"abc", "x.com"));
    assert_eq!((nodes[2].password.as_str(), nodes[2].snell_version), (" spaced psk 1 ", 6));
    assert_eq!(nodes[3].password, "\"ab\"cd\"");
    assert_eq!((nodes[4].password.as_str(), nodes[4].underlying_proxy.as_str()), ("pw", "Entry, Group"));
}

