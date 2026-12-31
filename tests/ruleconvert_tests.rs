//! Integration tests for ruleset conversion across Clash, Surge/Surfboard/Loon/Mellow/Quan/QuanX, and sing-box.

use serde_json::{json, Value};
use subconverter_rs::generator::ruleconvert::{
    convert_ruleset, ruleset_to_clash_str, ruleset_to_singbox, ruleset_to_surge,
};
use subconverter_rs::model::{RulesetContent, RulesetType};
use subconverter_rs::utils::ini_reader::IniReader;

fn inline_rc(group: &str, rule: &str) -> RulesetContent {
    RulesetContent {
        rule_group: group.into(),
        rule_content: rule.into(),
        ..RulesetContent::default()
    }
}

fn remote_rc(group: &str, url: &str, rule_type: RulesetType, content: &str) -> RulesetContent {
    RulesetContent {
        rule_group: group.into(),
        rule_path: url.into(),
        rule_path_typed: format!("{}{url}", rule_type.prefix_str()),
        rule_type,
        rule_content: content.into(),
        update_interval: 86400,
    }
}

#[test]
fn convert_ruleset_surge_clash_and_quanx() {
    let surge = "DOMAIN-SUFFIX,example.com\nIP-CIDR,10.0.0.0/8,no-resolve\n";
    assert_eq!(convert_ruleset(surge, RulesetType::Surge), surge);

    let clash_domain = "payload:\n  - '.google.com'\n  - '+.openai.com'\n  - 'exact.org'\n";
    let dom_out = convert_ruleset(clash_domain, RulesetType::ClashDomain);
    assert!(dom_out.contains("DOMAIN-SUFFIX,google.com"));
    assert!(dom_out.contains("DOMAIN-SUFFIX,openai.com"));
    assert!(dom_out.contains("DOMAIN,exact.org"));

    let clash_ip = "payload:\n  - '192.168.1.0/24'\n  - '2001:db8::/32'\n";
    let ip_out = convert_ruleset(clash_ip, RulesetType::ClashIpCidr);
    assert!(ip_out.contains("IP-CIDR,192.168.1.0/24"));
    assert!(ip_out.contains("IP-CIDR6,2001:db8::/32"));

    let clash_classical = "payload:\n  - DOMAIN-KEYWORD,github\n  - PROCESS-NAME,curl\n";
    let cls_out = convert_ruleset(clash_classical, RulesetType::ClashClassical);
    assert!(cls_out.contains("DOMAIN-KEYWORD,github"));
    assert!(cls_out.contains("PROCESS-NAME,curl"));

    let qx = "host, api.example.com, Proxy\nhost-suffix, test.com, DIRECT\nip6-cidr, 2001:db8::/32, Proxy\n";
    let qx_out = convert_ruleset(qx, RulesetType::QuanX);
    assert!(qx_out.contains("DOMAIN,api.example.com"));
    assert!(qx_out.contains("DOMAIN-SUFFIX,test.com"));
    assert!(qx_out.contains("IP-CIDR6,2001:db8::/32"));
}

#[test]
fn ruleset_to_clash_boundary_empty_inline_and_cap() {
    let entries = vec![
        inline_rc("DIRECT", "[]"),
        remote_rc(
            "PROXY",
            "https://example.com/list.txt",
            RulesetType::Surge,
            "DOMAIN-FAKE,nope.test\nDOMAIN,a.test\nDOMAIN-SUFFIX,b.test\nDOMAIN-KEYWORD,c\n",
        ),
        inline_rc("FINAL_GRP", "[]FINAL"),
    ];

    let existing = vec!["DOMAIN,orig.test,DIRECT".to_string()];
    let out = ruleset_to_clash_str(&entries, false, true, &existing, 2);
    assert!(out.starts_with("rules:\n"));
    assert!(out.contains("DOMAIN,orig.test,DIRECT"));
    assert!(out.contains("DOMAIN,a.test,PROXY"));
    assert!(out.contains("DOMAIN-SUFFIX,b.test,PROXY"));
    assert!(!out.contains("DOMAIN-KEYWORD,c"));
    assert!(!out.contains("DOMAIN-FAKE"));
    assert!(!out.contains("MATCH,FINAL_GRP"));

    // Without cap, inline []FINAL becomes MATCH,<group> and overwrite drops existing.
    let full = ruleset_to_clash_str(&entries, true, false, &existing, 0);
    assert!(full.starts_with("Rule:\n"));
    assert!(!full.contains("orig.test"));
    assert!(full.contains("MATCH,FINAL_GRP"));
}

#[test]
fn ruleset_to_surge_all_target_versions() {
    let sample_url = "https://example.com/rules.list";
    let body = "DOMAIN,alpha.test\nIP-CIDR6,2001:db8::/32\nAND,((DOMAIN,x.test),(DST-PORT,443))\n";
    let entries = vec![
        inline_rc("DIRECT", "[]"),
        inline_rc("PROXY", "[]GEOIP,US"),
        remote_rc("PROXY", sample_url, RulesetType::Surge, body),
        inline_rc("MATCH_GRP", "[]FINAL"),
    ];

    let targets = [
        (0, "RoutingRule"),
        (-1, "filter_local"),
        (-2, "TCP"),
        (-3, "Rule"),
        (-4, "Rule"),
        (2, "Rule"),
        (4, "Rule"),
    ];
    for (ver, expected_section) in targets {
        let mut ini = IniReader::new();
        ini.store_any_line = true;
        ini.set(expected_section, "{NONAME}", "DOMAIN,old.test,DIRECT");
        ruleset_to_surge(&mut ini, &entries, ver, true, "http://127.0.0.1:25500", 0);
        let text = ini.to_ini_string();
        assert!(text.contains(&format!("[{expected_section}]")), "ver={ver}: {text}");
        assert!(!text.contains("old.test"), "overwrite failed for ver={ver}");
        match ver {
            -1 => assert!(text.contains("[filter_remote]") || text.contains("GEOIP,US")),
            -4 => assert!(text.contains("[Remote Rule]") || text.contains("RULE-SET")),
            _ => assert!(text.contains("GEOIP,US") || text.contains("FINAL,MATCH_GRP")),
        }
    }

    // max_allowed_rules stops inline expansion accurately.
    let capped_entries = vec![
        inline_rc("G1", "[]DOMAIN,one.test"),
        inline_rc("G2", "[]DOMAIN,two.test"),
        inline_rc("G3", "[]DOMAIN,three.test"),
    ];
    let mut ini = IniReader::new();
    ini.store_any_line = true;
    ruleset_to_surge(&mut ini, &capped_entries, 4, true, "", 2);
    let txt = ini.to_ini_string();
    assert!(txt.contains("one.test"));
    assert!(txt.contains("two.test"));
    assert!(!txt.contains("three.test"));
}

#[test]
fn ruleset_to_singbox_ipcidr6_source_prefix_final_and_case_sensitivity() {
    let entries = vec![
        inline_rc("DIRECT", "[]"),
        remote_rc(
            "PROXY",
            "https://example.com/sb.list",
            RulesetType::Surge,
            "IP-CIDR6,2001:db8::/32\nSRC-IP-CIDR,192.168.0.0/16\nSRC-PORT,8080\nPROCESS-NAME,MyApp.EXE\nDOMAIN-REGEX,^Api\\.Example\\.COM$\nUSER,AliceAdmin\n",
        ),
    ];

    let mut root = json!({
        "route": {
            "final": "ExistingFinal",
            "rules": [{"domain": ["keep.test"], "outbound": "DIRECT"}]
        }
    });
    ruleset_to_singbox(&mut root, &entries, false, true, 0);

    // Existing route.final must NOT be overwritten with "".
    assert_eq!(root["route"]["final"], "ExistingFinal");

    let rules = root["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["clash_mode"] == "Global"));
    let grouped = rules
        .iter()
        .find(|r| r["outbound"] == "PROXY")
        .expect("grouped PROXY rule object");
    assert_eq!(grouped["ip_cidr"], json!(["2001:db8::/32"]));
    assert_eq!(grouped["source_ip_cidr"], json!(["192.168.0.0/16"]));
    assert_eq!(grouped["source_port"], json!([8080]));
    assert_eq!(grouped["process_name"], json!(["MyApp.EXE"]));
    assert_eq!(grouped["domain_regex"], json!(["^Api\\.Example\\.COM$"]));
    assert_eq!(grouped["user"], json!(["AliceAdmin"]));

    // Inline []FINAL replaces route.final.
    let final_entries = vec![inline_rc("OverrideFinal", "[]FINAL")];
    ruleset_to_singbox(&mut root, &final_entries, true, false, 0);
    assert_eq!(root["route"]["final"], "OverrideFinal");

    // Cap enforcement on sing-box ruleset loop.
    let mut cap_root = Value::Object(serde_json::Map::new());
    ruleset_to_singbox(
        &mut cap_root,
        &[remote_rc(
            "P",
            "https://example.com/cap.list",
            RulesetType::Surge,
            "DOMAIN,1.test\nDOMAIN,2.test\nDOMAIN,3.test\n",
        )],
        true,
        false,
        2,
    );
    let cap_domains = cap_root["route"]["rules"][1]["domain"].as_array().unwrap();
    assert_eq!(cap_domains.len(), 2);
}
