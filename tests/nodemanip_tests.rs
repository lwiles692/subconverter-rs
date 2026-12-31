//! Integration tests for `matcher` and `nodemanip` node filtering, matching,
//! remark sanitization/deduplication, emoji handling, and preprocessing.

use std::collections::HashSet;

use subconverter_rs::generator::matcher::{
    apply_matcher, group_generate, match_range, process_remark, resolve_group_members,
};
use subconverter_rs::generator::nodemanip::{filter_nodes, preprocess_nodes, remove_emoji};
use subconverter_rs::generator::ExtraSettings;
use subconverter_rs::model::{Proxy, ProxyGroupConfig, ProxyGroupType, ProxyType, RegexMatchConfig};

fn mk_node(remark: &str, group: &str, group_id: i32, ptype: ProxyType, host: &str, port: u16) -> Proxy {
    Proxy {
        remark: remark.into(),
        group: group.into(),
        group_id,
        proxy_type: ptype,
        hostname: host.into(),
        port,
        ..Proxy::default()
    }
}

#[test]
fn match_range_covers_exact_spans_exclusions_and_bounds() {
    assert!(match_range("3", 3));
    assert!(!match_range("3", 4));
    assert!(match_range("2-5", 2));
    assert!(match_range("2-5", 5));
    assert!(!match_range("2-5", 6));

    // Negative exclude regression (!-1).
    assert!(!match_range("!-1", -1));
    assert!(match_range("!-1", 0));
    assert!(match_range("!-1", 1));

    // Exclusion reset regressions (!2,!3 and 1-5,!3).
    assert!(!match_range("!2,!3", 2));
    assert!(!match_range("!2,!3", 3));
    assert!(match_range("!2,!3", 4));
    assert!(match_range("1-5,!3", 1));
    assert!(!match_range("1-5,!3", 3));
    assert!(match_range("1-5,!3", 5));
    assert!(!match_range("1-5,!3", 6));

    // Open-ended bounds.
    assert!(match_range("4-", 4));
    assert!(match_range("4-", 1));
    assert!(!match_range("4-", 5));
    assert!(match_range("4+", 4));
    assert!(match_range("4+", 9));
    assert!(!match_range("4+", 3));
}

#[test]
fn apply_matcher_group_insert_type_port_and_server() {
    let inserted = mk_node("Ins0", "GAlpha", -1, ProxyType::AnyTLS, "at.example.com", 443);
    let regular = mk_node("Reg0", "GBeta", 0, ProxyType::Shadowsocks, "ss.example.com", 8388);

    // !!GROUP and !!GROUPID.
    let (ok, rest) = apply_matcher("!!GROUP=Alpha!!Ins", &inserted);
    assert!(ok);
    assert_eq!(rest, "Ins");
    assert!(!apply_matcher("!!GROUP=Alpha!!", &regular).0);
    assert!(apply_matcher("!!GROUPID=0!!", &regular).0);
    assert!(!apply_matcher("!!GROUPID=0!!", &inserted).0);

    // Regression: !!INSERT=0 ignores group_id >= 0 and does not match group_id == -1; !!INSERT=1 matches -1.
    assert!(!apply_matcher("!!INSERT=0!!", &inserted).0);
    assert!(!apply_matcher("!!INSERT=0!!", &regular).0);
    assert!(apply_matcher("!!INSERT=1!!", &inserted).0);
    assert!(!apply_matcher("!!INSERT=1!!", &regular).0);

    // Regression: !!TYPE=ANYTLS must not panic or miss AnyTLS.
    assert!(apply_matcher("!!TYPE=ANYTLS!!", &inserted).0);
    assert!(!apply_matcher("!!TYPE=ANYTLS!!", &regular).0);
    assert!(apply_matcher("!!TYPE=SS|VMESS!!", &regular).0);

    // !!PORT and !!SERVER.
    assert!(apply_matcher("!!PORT=443!!", &inserted).0);
    assert!(!apply_matcher("!!PORT=8388!!", &inserted).0);
    assert!(apply_matcher("!!PORT=8000-9000!!", &regular).0);
    assert!(apply_matcher("!!SERVER=at\\.example\\.com!!", &inserted).0);
    assert!(!apply_matcher("!!SERVER=nope\\.test!!", &inserted).0);
}

#[test]
fn process_remark_and_group_generate_direct_fallback() {
    let mut seen = HashSet::new();
    let mut r1 = "HK=01, fast".to_string();
    process_remark(&mut r1, &mut seen, true);
    assert_eq!(r1, "\"HK-01, fast\"");

    let mut r2 = "HK=01, fast".to_string();
    process_remark(&mut r2, &mut seen, true);
    assert_ne!(r2, r1);
    assert!(r2.contains("HK-01"));

    let mut r3 = "JP=01, slow".to_string();
    process_remark(&mut r3, &mut seen, false);
    assert_eq!(r3, "JP-01, slow");

    let nodes = vec![
        mk_node("HK 01", "G", 0, ProxyType::Shadowsocks, "a.test", 8388),
        mk_node("US 01", "G", 0, ProxyType::VMess, "b.test", 443),
    ];
    let mut out = Vec::new();
    group_generate("[]LiteralChoice", &nodes, &mut out, false);
    assert!(out.is_empty());
    group_generate("[]LiteralChoice", &nodes, &mut out, true);
    assert_eq!(out, vec!["LiteralChoice"]);

    out.clear();
    group_generate("NoMatchRegex", &nodes, &mut out, true);
    assert!(out.is_empty());

    let cfg = ProxyGroupConfig {
        name: "Empty".into(),
        group_type: ProxyGroupType::Select,
        proxies: vec!["NoMatch".into()],
        ..ProxyGroupConfig::default()
    };
    let members = resolve_group_members(&cfg, &nodes, true);
    assert_eq!(members, vec!["DIRECT"]);
}

#[test]
fn filter_nodes_remove_emoji_and_preprocess_pipeline() {
    let mut nodes = vec![
        mk_node("expired plan", "G", 0, ProxyType::Shadowsocks, "a.test", 1),
        mk_node("🇭🇰 North America 01", "G", 0, ProxyType::Shadowsocks, "b.test", 2),
        mk_node("🇺🇸 HK Node (10x)", "G", 0, ProxyType::VMess, "c.test", 3),
        mk_node("America 02", "G", 0, ProxyType::Trojan, "d.test", 4),
    ];
    filter_nodes(
        &mut nodes,
        &["expired".into()],
        &["America|HK".into()],
        7,
    );
    assert_eq!(nodes.len(), 3);
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(n.id, idx as u32);
        assert_eq!(n.group_id, 7);
    }

    // remove_emoji edge cases: empty, 1-byte, leading emoji, emoji-only revert.
    assert_eq!(remove_emoji(""), "");
    assert_eq!(remove_emoji("A"), "A");
    assert_eq!(remove_emoji("🇭🇰 HK-1"), "HK-1");
    assert_eq!(remove_emoji("🇭🇰"), "🇭🇰");
    assert_eq!(remove_emoji("🇭🇰   "), "🇭🇰");

    // preprocess_nodes: rename with \\1 backref, lookbehind emoji (?<!North\s), total-order sort.
    let ext = ExtraSettings {
        remove_emoji: true,
        add_emoji: true,
        sort_flag: true,
        rename_array: vec![RegexMatchConfig {
            match_pattern: r"\((\d+)x\)".into(),
            replace: r"[\1]".into(),
            script: String::new(),
        }],
        emoji_array: vec![RegexMatchConfig {
            match_pattern: r"(?<!North\s)America".into(),
            replace: "🇺🇸".into(),
            script: String::new(),
        }],
        ..ExtraSettings::default()
    };
    preprocess_nodes(&mut nodes, &ext);

    let remarks: Vec<&str> = nodes.iter().map(|n| n.remark.as_str()).collect();
    assert!(remarks.contains(&"North America 01"));
    assert!(remarks.contains(&"🇺🇸 America 02"));
    assert!(remarks.contains(&"HK Node [10]"));
    let mut sorted = remarks.clone();
    sorted.sort();
    assert_eq!(remarks, sorted);
}
