//! Integration tests for all proxy exporters (Clash/ClashR, Sing-Box, Surge,
//! Surfboard, Quan, QuanX, Loon, Mellow, Single, SSSub, SSD, and Clash script).

use serde_json::Value;
use subconverter_rs::generator::clash::proxy_to_clash;
use subconverter_rs::generator::clash_script::render_clash_script;
use subconverter_rs::generator::loon_mellow::{proxy_to_loon, proxy_to_mellow};
use subconverter_rs::generator::quan::proxy_to_quan;
use subconverter_rs::generator::quanx::proxy_to_quanx;
use subconverter_rs::generator::singbox::proxy_to_singbox;
use subconverter_rs::generator::single_ssd::{
    proxy_to_single, proxy_to_ssd, proxy_to_sssub, SINGLE_SS, SINGLE_SSR, SINGLE_TROJAN,
    SINGLE_VMESS,
};
use subconverter_rs::generator::surge::proxy_to_surge;
use subconverter_rs::generator::ExtraSettings;
use subconverter_rs::model::{
    Proxy, ProxyGroupConfig, ProxyGroupType, ProxyType, RulesetContent, RulesetType,
};
use subconverter_rs::utils::base64::base64_decode;
use subconverter_rs::utils::TriBool;

fn sample_nodes() -> Vec<Proxy> {
    vec![
        Proxy {
            proxy_type: ProxyType::Shadowsocks,
            remark: "HK SS".into(),
            group: "G1".into(),
            hostname: "ss.example.com".into(),
            port: 8388,
            encrypt_method: "aes-256-gcm".into(),
            password: "12345".into(),
            plugin: "obfs-local".into(),
            plugin_option: "obfs=tls;obfs-host=bing.com".into(),
            udp: TriBool::True,
            tcp_fast_open: TriBool::False,
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::ShadowsocksR,
            remark: "TW SSR".into(),
            group: "G1".into(),
            hostname: "ssr.example.com".into(),
            port: 8443,
            encrypt_method: "none".into(),
            password: "ssrpw".into(),
            protocol: "auth_aes128_md5".into(),
            protocol_param: "1:a".into(),
            obfs: "tls1.2_ticket_auth".into(),
            obfs_param: "b.com".into(),
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::VMess,
            remark: "SG VMess".into(),
            hostname: "vm.example.com".into(),
            port: 443,
            user_id: "11111111-2222-3333-4444-555555555555".into(),
            alter_id: 0,
            encrypt_method: "auto".into(),
            transfer_protocol: "ws".into(),
            host: "cdn.example.com".into(),
            path: "/ws".into(),
            tls_secure: true,
            server_name: "vm.example.com".into(),
            allow_insecure: TriBool::True,
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::Trojan,
            remark: "US Trojan".into(),
            hostname: "tj.example.com".into(),
            port: 443,
            password: "tjpw".into(),
            host: "tj.example.com".into(),
            tls_secure: true,
            allow_insecure: TriBool::False,
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::Snell,
            remark: "UK Snell".into(),
            hostname: "sn.example.com".into(),
            port: 12345,
            password: "99999".into(),
            snell_version: 3,
            obfs: "http".into(),
            host: "bing.com".into(),
            udp: TriBool::True,
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::WireGuard,
            remark: "AU WG".into(),
            hostname: "wg.example.com".into(),
            port: 51820,
            self_ip: "10.0.0.2".into(),
            self_ipv6: "fd00::2".into(),
            public_key: "pub==".into(),
            private_key: "priv==".into(),
            pre_shared_key: "psk==".into(),
            dns_servers: vec!["1.1.1.1".into()],
            mtu: 1420,
            udp: TriBool::True,
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::Hysteria2,
            remark: "JP HY2".into(),
            hostname: "hy2.example.com".into(),
            port: 443,
            password: "hy2pw".into(),
            up_speed: 50,
            down_speed: 200,
            obfs: "salamander".into(),
            obfs_param: "obfspw".into(),
            sni: "hy2.example.com".into(),
            allow_insecure: TriBool::True,
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::AnyTLS,
            remark: "KR AnyTLS".into(),
            hostname: "at.example.com".into(),
            port: 443,
            password: "atpw".into(),
            sni: "at.example.com".into(),
            tls_secure: true,
            udp: TriBool::True,
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::SOCKS5,
            remark: "DE SOCKS5".into(),
            hostname: "sk.example.com".into(),
            port: 1080,
            username: "su".into(),
            password: "sp".into(),
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::HTTPS,
            remark: "FR HTTPS".into(),
            hostname: "hp.example.com".into(),
            port: 8443,
            username: "hu".into(),
            password: "hp".into(),
            tls_secure: true,
            ..Proxy::default()
        },
    ]
}

fn sample_groups() -> Vec<ProxyGroupConfig> {
    vec![
        ProxyGroupConfig {
            name: "Auto".into(),
            group_type: ProxyGroupType::Smart,
            proxies: vec![".*".into()],
            url: "http://www.gstatic.com/generate_204".into(),
            interval: 300,
            tolerance: 50,
            ..ProxyGroupConfig::default()
        },
        ProxyGroupConfig {
            name: "EmptyGrp".into(),
            group_type: ProxyGroupType::Select,
            proxies: vec!["no_such_node".into()],
            ..ProxyGroupConfig::default()
        },
        ProxyGroupConfig {
            name: "SingleStatic".into(),
            group_type: ProxyGroupType::URLTest,
            proxies: vec!["HK SS".into()],
            url: "http://www.gstatic.com/generate_204".into(),
            interval: 300,
            tolerance: 100,
            ..ProxyGroupConfig::default()
        },
    ]
}

fn sample_rules() -> Vec<RulesetContent> {
    vec![
        RulesetContent {
            rule_group: "DIRECT".into(),
            rule_type: RulesetType::Surge,
            rule_content: "[]DOMAIN-SUFFIX,local".into(),
            ..RulesetContent::default()
        },
        RulesetContent {
            rule_group: "Auto".into(),
            rule_type: RulesetType::Surge,
            rule_content: "[]FINAL".into(),
            ..RulesetContent::default()
        },
    ]
}

#[test]
fn clash_styles_field_names_clashr_snell_hy2_and_script() {
    let base = "port: 7890\nmode: rule\nrules:\n  - DOMAIN,keep.example.com,DIRECT\n";
    let groups = sample_groups();
    let rules = sample_rules();

    for style in ["flow", "block", "compact"] {
        let mut nodes = sample_nodes();
        let ext = ExtraSettings {
            clash_new_field_name: true,
            clash_proxies_style: style.into(),
            clash_proxy_groups_style: style.into(),
            ..ExtraSettings::default()
        };
        let yaml = proxy_to_clash(&mut nodes, base, &rules, &groups, false, &ext);
        assert!(yaml.contains("proxies:"));
        assert!(yaml.contains("proxy-groups:"));
        assert!(yaml.contains("ws-opts:"));
        assert!(yaml.contains("psk: \"99999\"") || yaml.contains("psk: '99999'"));
        assert!(yaml.contains("password: \"12345\""));
        assert!(yaml.contains("cipher: dummy"));
        assert!(yaml.contains("up: 50"));
        assert!(yaml.contains("down: 200"));
        assert!(yaml.contains("DIRECT"));
    }

    // Legacy field names + clashR param names.
    let mut nodes = sample_nodes();
    let legacy = ExtraSettings { clash_new_field_name: false, ..ExtraSettings::default() };
    let out_r = proxy_to_clash(&mut nodes, "port: 7890\n", &rules, &groups, true, &legacy);
    assert!(out_r.contains("Proxy:") && out_r.contains("Proxy Group:"));
    assert!(out_r.contains("ws-path:") && out_r.contains("protocolparam:") && out_r.contains("obfsparam:"));

    // nodelist mode.
    let mut nl_nodes = sample_nodes();
    let nl = proxy_to_clash(&mut nl_nodes, "", &[], &[], false, &ExtraSettings { nodelist: true, ..ExtraSettings::default() });
    assert!(nl.starts_with("proxies:") && !nl.contains("proxy-groups:"));

    // clash_script mode + direct render_clash_script.
    let mut sc_nodes = sample_nodes();
    let sc_ext = ExtraSettings { clash_new_field_name: true, clash_script: true, ..ExtraSettings::default() };
    let sc = proxy_to_clash(&mut sc_nodes, "port: 7890\n", &rules, &groups, false, &sc_ext);
    assert!(sc.contains("script:"));
    let py = render_clash_script(&rules, "", "classical");
    assert!(py.contains("def main(ctx, md):") && py.contains("return \"Auto\""));

    // Invalid base YAML returns empty string.
    let mut bad_nodes = sample_nodes();
    assert_eq!(proxy_to_clash(&mut bad_nodes, ": [invalid", &[], &[], false, &ExtraSettings::default()), "");
}

#[test]
fn singbox_preserve_order_anytls_and_global_mode() {
    let mut nodes = sample_nodes();
    let ext = ExtraSettings { singbox_add_clash_modes: true, ..ExtraSettings::default() };
    let base = r#"{"log":{"level":"info"},"inbounds":[],"route":{"final":"DIRECT"}}"#;
    let out = proxy_to_singbox(&mut nodes, base, &sample_rules(), &sample_groups(), &ext);
    let val: Value = serde_json::from_str(&out).expect("valid sing-box JSON");

    // preserve_order: log comes before outbounds.
    let keys: Vec<&str> = val.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys[0], "log");
    let obs = val["outbounds"].as_array().unwrap();
    let anytls = obs.iter().find(|o| o["type"] == "anytls").expect("anytls outbound");
    assert_eq!(anytls["password"], "atpw");
    assert!(obs.iter().any(|o| o["tag"] == "GLOBAL") && obs.iter().any(|o| o["tag"] == "DIRECT"));
}

#[test]
fn surge_versions_surfboard_quan_quanx_loon_mellow() {
    let base = "[General]\nloglevel = notify\n[Proxy]\n[Proxy Group]\n[Rule]\n";
    let groups = sample_groups();
    let rules = sample_rules();

    for ver in [-3, 2, 3, 4] {
        let mut nodes = sample_nodes();
        let out = proxy_to_surge(&mut nodes, base, &rules, &groups, ver, &ExtraSettings::default());
        assert!(out.contains("DIRECT = direct"));
        if ver == 4 || ver == -3 {
            let tj_line = out.lines().find(|l| l.starts_with("US Trojan =")).unwrap();
            assert!(!tj_line.contains("version="), "stray version= on Trojan: {tj_line}");
            assert!(out.contains("[WireGuard "));
        } else {
            assert!(!out.contains("US Trojan ="));
            assert!(!out.contains("[WireGuard "));
        }
        if ver == 4 { assert!(out.contains("smart,") && out.contains("url=")); }
    }

    // Quan nodelist base64 + SS /?group= fix (with and without plugin).
    let mut no_plugin = sample_nodes()[0].clone();
    no_plugin.plugin.clear();
    let mut q_nodes = vec![sample_nodes()[0].clone(), no_plugin];
    let q_out = base64_decode(&proxy_to_quan(&mut q_nodes, "", &[], &[], &ExtraSettings { nodelist: true, ..ExtraSettings::default() }), false);
    assert!(q_out.contains("/?plugin=") && q_out.contains("&group=") && q_out.contains("/?group="));
    let mut q_full = sample_nodes();
    let q_ini = proxy_to_quan(&mut q_full, "[SERVER]\n[POLICY]\n[TCP]\n", &rules, &groups, &ExtraSettings::default());
    assert!(q_ini.contains("[POLICY]"));

    // QuanX: <2-node forced static group must omit check-interval=.
    let mut qx_nodes = sample_nodes();
    let qx_base = "[general]\n[server_local]\n[policy]\n[filter_local]\n";
    let qx_out = proxy_to_quanx(&mut qx_nodes, qx_base, &rules, &groups, &ExtraSettings::default());
    let single_line = qx_out.lines().find(|l| l.contains("SingleStatic")).unwrap();
    assert!(single_line.contains("static="));
    assert!(!single_line.contains("check-interval="));

    // Loon nodelist dedup.
    let mut dup_loon = vec![
        sample_nodes()[0].clone(),
        sample_nodes()[0].clone(),
    ];
    let loon_ext = ExtraSettings {
        nodelist: true,
        ..ExtraSettings::default()
    };
    let loon_out = proxy_to_loon(&mut dup_loon, "", &[], &[], &loon_ext);
    let loon_lines: Vec<&str> = loon_out.lines().collect();
    assert_eq!(loon_lines.len(), 2);
    assert_ne!(
        loon_lines[0].split(" = ").next(),
        loon_lines[1].split(" = ").next()
    );

    // Mellow populated fields regression (SS without plugin, VMess, SOCKS5).
    let mut m_nodes = sample_nodes();
    m_nodes[0].plugin.clear();
    let m_out = proxy_to_mellow(&mut m_nodes, "[Endpoint]\n", &rules, &groups, &ExtraSettings::default());
    assert!(m_out.contains("address=sk.example.com, port=1080, user=su, pass=sp"));
    assert!(m_out.contains("ss.example.com") && m_out.contains("vmess1://"));
}

#[test]
fn single_sssub_and_ssd_regressions() {
    let mut nodes = vec![
        sample_nodes()[0].clone(), // SS
        sample_nodes()[1].clone(), // SSR (cipher "none")
        sample_nodes()[2].clone(), // VMess
        sample_nodes()[3].clone(), // Trojan
        Proxy {
            proxy_type: ProxyType::Shadowsocks,
            remark: "BadSSR".into(),
            hostname: "bad.test".into(),
            port: 8388,
            encrypt_method: "aes-256-gcm".into(), // valid SS, not SSR-only
            password: "pw".into(),
            ..Proxy::default()
        },
    ];
    let ext = ExtraSettings {
        nodelist: true,
        ..ExtraSettings::default()
    };
    let mixed = proxy_to_single(
        &mut nodes,
        SINGLE_SS | SINGLE_SSR | SINGLE_VMESS | SINGLE_TROJAN,
        &ext,
    );
    assert!(mixed.contains("ss://"));
    assert!(mixed.contains("ssr://"));
    assert!(mixed.contains("vmess://"));
    assert!(mixed.contains("trojan://"));

    // No stale proxyStr duplication when skipping incompatible node.
    let mut ssr_only_nodes = vec![sample_nodes()[1].clone(), sample_nodes()[0].clone()];
    let ssr_only = proxy_to_single(&mut ssr_only_nodes, SINGLE_SSR, &ext);
    assert_eq!(ssr_only.lines().count(), 1);

    // SSSub invalid base_conf falls back gracefully.
    let mut ss_nodes = vec![sample_nodes()[0].clone()];
    let sssub = proxy_to_sssub("not json", &mut ss_nodes, &ExtraSettings::default());
    let arr: Value = serde_json::from_str(&sssub).expect("valid JSON array");
    assert_eq!(arr.as_array().unwrap().len(), 1);
    assert_eq!(arr[0]["server"], "ss.example.com");

    // SSD with trailing ';' and post-2038 expiry.
    let mut ssd_nodes = vec![sample_nodes()[0].clone()];
    let ssd = proxy_to_ssd(
        &mut ssd_nodes,
        "TestAir",
        "upload=1073741824; download=2147483648; total=10737418240; expire=2300000000;",
        &ExtraSettings::default(),
    );
    assert!(ssd.starts_with("ssd://"));
    let decoded = base64_decode(ssd.strip_prefix("ssd://").unwrap(), false);
    let obj: Value = serde_json::from_str(&decoded).unwrap();
    assert_eq!(obj["airport"], "TestAir");
    assert!(obj["expiry"].as_str().unwrap().starts_with("2042-"));
}

#[test]
fn mihomo_e2e_regressions_vmess_grpc_and_hysteria1_mbps() {
    let yaml = r#"
proxies:
  - name: "VMess gRPC"
    type: vmess
    server: 127.0.0.1
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    servername: localhost
    network: grpc
    grpc-opts:
      grpc-service-name: vmgrpc
  - name: "Hy1 Mbps Only"
    type: hysteria
    server: 127.0.0.1
    port: 443
    up: 100 Mbps
    down: 200 Mbps
    auth-str: hy1auth
    obfs: hy1obfs
"#;
    let mut nodes = Vec::new();
    subconverter_rs::parser::clash::explode_clash(yaml, &mut nodes);
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[1].up_speed, 100);
    assert_eq!(nodes[1].down_speed, 200);

    let ext = ExtraSettings {
        clash_new_field_name: true,
        nodelist: true,
        ..ExtraSettings::default()
    };
    let clash_out = proxy_to_clash(&mut nodes, "", &[], &[], false, &ext);
    let grpc_line = clash_out.lines().find(|l| l.contains("VMess gRPC")).unwrap();
    assert_eq!(grpc_line.matches("servername:").count(), 1, "{grpc_line}");
    assert!(clash_out.contains("up-speed: 100") && clash_out.contains("down-speed: 200"));

    let sb_out = proxy_to_singbox(&mut nodes[1..2].to_vec(), "{}", &[], &[], &ext);
    let sb_json: Value = serde_json::from_str(&sb_out).unwrap();
    let hy1 = sb_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["type"] == "hysteria")
        .unwrap();
    assert_eq!(hy1["up_mbps"], 100);
    assert_eq!(hy1["down_mbps"], 200);
}

#[test]
fn vless_and_snell_v4_v5_exporters_and_matcher_roundtrip() {
    use subconverter_rs::generator::matcher::apply_matcher;
    use subconverter_rs::generator::single_ssd::{proxy_to_single, SINGLE_SS, SINGLE_SSR, SINGLE_TROJAN, SINGLE_VMESS};
    use subconverter_rs::parser::{explode, explode_sub};
    use subconverter_rs::utils::TriBool;

    let nodes = vec![
        Proxy {
            proxy_type: ProxyType::VLESS,
            remark: "VL Reality".into(),
            hostname: "2001:db8::1".into(),
            port: 443,
            user_id: "11111111-2222-3333-4444-555555555555".into(),
            transfer_protocol: "tcp".into(),
            flow: "xtls-rprx-vision".into(),
            tls_secure: true,
            server_name: "www.example.com".into(),
            fingerprint: "chrome".into(),
            public_key: "PUBKEY123".into(),
            short_id: "1234e5".into(),
            udp: TriBool::True,
            tcp_fast_open: TriBool::True,
            allow_insecure: TriBool::False,
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::VLESS,
            remark: "VL WS".into(),
            hostname: "ws.example.com".into(),
            port: 8443,
            user_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            transfer_protocol: "ws".into(),
            tls_secure: true,
            server_name: "ws.example.com".into(),
            host: "cdn.example.com".into(),
            path: "/vless-ws?ed=2048".into(),
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::VLESS,
            remark: "VL gRPC".into(),
            hostname: "grpc.example.com".into(),
            port: 443,
            user_id: "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            transfer_protocol: "grpc".into(),
            tls_secure: true,
            path: "svc".into(),
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::VLESS,
            remark: "VL HTTP".into(),
            hostname: "http.example.com".into(),
            port: 80,
            user_id: "cccccccc-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            transfer_protocol: "http".into(),
            host: "h.example.com".into(),
            path: "/hp".into(),
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::VLESS,
            remark: "VL H2".into(),
            hostname: "h2.example.com".into(),
            port: 443,
            user_id: "dddddddd-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            transfer_protocol: "h2".into(),
            tls_secure: true,
            host: "h2cdn.example.com".into(),
            path: "/h2p".into(),
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::VLESS,
            remark: "VL KCP".into(),
            hostname: "kcp.example.com".into(),
            port: 9000,
            user_id: "eeeeeeee-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
            transfer_protocol: "kcp".into(),
            fake_type: "srtp".into(),
            ..Proxy::default()
        },
        Proxy {
            proxy_type: ProxyType::Snell,
            remark: "Snell v5".into(),
            hostname: "sn5.example.com".into(),
            port: 6160,
            password: "123456".into(),
            obfs: "http".into(),
            host: "obfs.example.com".into(),
            obfs_uri: "/u?a=1".into(),
            snell_version: 5,
            snell_reuse: TriBool::True,
            ..Proxy::default()
        },
    ];

    assert!(apply_matcher("!!TYPE=VLESS", &nodes[0]).0);
    assert!(!apply_matcher("!!TYPE=VLESS", &nodes[6]).0);

    let ext = ExtraSettings {
        clash_new_field_name: true,
        nodelist: true,
        ..ExtraSettings::default()
    };
    let clash_out = proxy_to_clash(&mut nodes.clone(), "", &[], &[], false, &ext);
    assert!(clash_out.contains("type: vless"));
    assert!(clash_out.contains("flow: xtls-rprx-vision"));
    assert!(clash_out.contains("short-id: \"1234e5\""));
    assert!(clash_out.contains("network: http"));
    assert!(clash_out.contains("network: h2"));
    assert!(!clash_out.contains("VL KCP"));
    assert!(clash_out.contains("version: 5"));
    assert!(clash_out.contains("reuse: true"));
    assert!(clash_out.contains("uri: \"/u?a=1\""));
    assert!(clash_out.contains("path: \"/vless-ws?ed=2048\""));
    assert!(clash_out.contains("psk: \"123456\""));

    // Surge 6 exports VLESS (tcp/ws/grpc only) and Snell v5; Surge 4/5/-3 skip VLESS.
    let s6 = proxy_to_surge(&mut nodes.clone(), "", &[], &[], 6, &ext);
    assert!(s6.contains("vless, 2001:db8::1, 443, username=11111111-2222-3333-4444-555555555555, flow=xtls-rprx-vision, reality-public-key=PUBKEY123, reality-short-id=1234e5, sni=www.example.com, client-fingerprint=chrome, skip-cert-verify=false, tfo=true, udp-relay=true"));
    assert!(s6.contains("VL WS = vless, ws.example.com, 8443"));
    assert!(s6.contains("ws-headers=Host:cdn.example.com"));
    assert!(s6.contains("VL gRPC = vless, grpc.example.com, 443"));
    assert!(!s6.contains("VL HTTP") && !s6.contains("VL H2") && !s6.contains("VL KCP"));
    assert!(s6.contains("obfs-uri=/u?a=1, version=5, reuse=true"));
    let s4 = proxy_to_surge(&mut nodes.clone(), "", &[], &[], 4, &ext);
    assert!(!s4.contains("vless,") && s4.contains("obfs-uri=/u?a=1, version=5, reuse=true"));

    // Surge 6 round-trip.
    let mut s6_parsed = Vec::new();
    explode_sub(&s6, &mut s6_parsed);
    assert_eq!(s6_parsed.iter().filter(|n| n.proxy_type == ProxyType::VLESS).count(), 3);
    let sn = s6_parsed.iter().find(|n| n.proxy_type == ProxyType::Snell).unwrap();
    assert_eq!((sn.snell_version, sn.snell_reuse, sn.obfs_uri.as_str()), (5, TriBool::True, "/u?a=1"));

    // Single-link export (target=v2ray & mixed) with IPv6 brackets and ext.skip_cert_verify override.
    let single_ext = ExtraSettings {
        nodelist: true,
        skip_cert_verify: TriBool::True,
        ..ExtraSettings::default()
    };
    let single_v2 = proxy_to_single(&mut nodes.clone(), SINGLE_VMESS, &single_ext);
    assert!(single_v2.contains("vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443?"));
    assert!(single_v2.contains("security=reality&allowInsecure=1&flow=xtls-rprx-vision"));
    assert!(single_v2.contains("type=kcp") && single_v2.contains("headerType=srtp"));
    let mixed = proxy_to_single(&mut nodes.clone(), SINGLE_SS | SINGLE_SSR | SINGLE_VMESS | SINGLE_TROJAN, &single_ext);
    assert_eq!(mixed, single_v2);
    let first_line = single_v2.lines().next().unwrap();
    let mut rt = Proxy::default();
    assert!(explode(first_line, &mut rt));
    assert_eq!((rt.proxy_type, rt.hostname.as_str(), rt.short_id.as_str()), (ProxyType::VLESS, "2001:db8::1", "1234e5"));
    assert!(rt.allow_insecure.is_true());

    // Sing-Box skips VLESS.
    let sb = proxy_to_singbox(&mut nodes[..1].to_vec(), "{}", &[], &[], &ext);
    let sb_json: Value = serde_json::from_str(&sb).unwrap();
    assert!(!sb_json["outbounds"].as_array().unwrap().iter().any(|o| o["type"] == "vless"));
}
