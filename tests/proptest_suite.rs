//! Property-based fuzz tests for utils, IniReader, parsers, sub_info, matchers, ruleconvert, and nodemanip.

use std::net::{Ipv4Addr, Ipv6Addr};
use proptest::prelude::*;
use subconverter_rs::generator::matcher::{apply_matcher, match_range};
use subconverter_rs::generator::nodemanip::{filter_nodes, preprocess_nodes, remove_emoji};
use subconverter_rs::generator::ruleconvert::convert_ruleset;
use subconverter_rs::generator::ExtraSettings;
use subconverter_rs::model::{Proxy, ProxyType, RegexMatchConfig, RulesetType};
use subconverter_rs::parser::info::{
    get_sub_info_from_header, get_sub_info_from_nodes, get_sub_info_from_ssd, sub_info_to_message,
};
use subconverter_rs::parser::{explode, explode_conf_content, explode_sub};
use subconverter_rs::utils::base64::{
    base64_decode, base64_decode_bytes, base64_encode, base64_encode_bytes,
    url_safe_base64_decode, url_safe_base64_encode,
};
use subconverter_rs::utils::file::is_in_scope;
use subconverter_rs::utils::ini_reader::IniReader;
use subconverter_rs::utils::network::{is_ipv4, is_ipv6, is_private_ip, parse_url, split_host_port};
use subconverter_rs::utils::string::{
    join, process_escape_char, replace_all_distinct, split, to_f64, to_i32, to_u16, trim_of,
    trim_whitespace,
};
use subconverter_rs::utils::urlencode::{
    get_url_arg, join_arguments, parse_query_pairs, url_decode, url_encode,
};
use subconverter_rs::utils::TriBool;

const URI_PREFIXES: &[&str] = &[
    "ss://", "ssr://", "vmess://", "vmess1://", "vless://", "trojan://", "snell://", "socks://",
    "http://", "https://", "hysteria2://", "hy2://", "anytls://", "Netch://", "ssd://",
    "tg://socks?", "proxies:\n", "Proxy:\n",
];
const ALL_PROXY_TYPES: &[ProxyType] = &[
    ProxyType::Unknown, ProxyType::Shadowsocks, ProxyType::ShadowsocksR, ProxyType::VMess,
    ProxyType::VLESS, ProxyType::Trojan, ProxyType::Snell, ProxyType::HTTP, ProxyType::HTTPS,
    ProxyType::SOCKS5, ProxyType::WireGuard, ProxyType::Hysteria, ProxyType::Hysteria2,
    ProxyType::AnyTLS,
];
const ALL_RULESET_TYPES: &[RulesetType] = &[
    RulesetType::Surge, RulesetType::QuanX, RulesetType::ClashDomain, RulesetType::ClashIpCidr,
    RulesetType::ClashClassical,
];

fn has_float_sentinel(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("nan") || lower.contains("inf")
}

fn ini_str() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just('['), Just(']'), Just('='), Just('\n'), Just('\r'), Just('\t'),
            Just('#'), Just(';'), Just('\\'), Just(' '), Just('/'), any::<char>(),
        ], 0..64,
    ).prop_map(|v| v.into_iter().collect())
}

fn url_bad_str() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just("%".into()), Just("+".into()), Just("%GG".into()), Just("%20".into()),
            Just("%F".into()), Just("%ff".into()), Just("=".into()), Just("&".into()),
            any::<char>().prop_map(|c| c.to_string()),
        ], 0..32,
    ).prop_map(|v| v.concat())
}

fn emoji_str() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just("🇭🇰".into()), Just("\u{1F1ED}".into()), Just("🇺🇸".into()),
            Just("👨‍👩‍👧‍👦".into()), Just("🎉".into()), Just("\u{200D}".into()),
            Just("\u{FE0F}".into()), Just(" ".into()), Just("a".into()),
            any::<char>().prop_map(|c| c.to_string()),
        ], 0..16,
    ).prop_map(|v| v.concat())
}

fn percent_str() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("0%".into()), Just("100%".into()), Just("150%".into()), Just("-25%".into()),
        Just("NaN%".into()), Just("inf%".into()), Just("-inf%".into()),
        (-1000.0f64..1000.0f64).prop_map(|v| format!("{v:.3}%")), any::<String>(),
    ]
}

fn amount_str() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("0B".into()), Just("10GB".into()), Just("100MB".into()), Just("-5GB".into()),
        Just("999999999999EB".into()), Just("NaNGB".into()), Just("infTB".into()), any::<String>(),
    ]
}

fn matcher_pfx() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("!!TYPE=".into()), Just("!!GROUP=".into()), Just("!!GROUPID=".into()),
        Just("!!PORT=".into()), Just("!!INSERT=".into()), Just("!!SERVER=".into()),
        Just("!!".into()), Just(String::new()),
    ]
}

fn tribool_strat() -> impl Strategy<Value = TriBool> {
    prop_oneof![Just(TriBool::Undef), Just(TriBool::False), Just(TriBool::True)]
}

fn make_proxy(remark: String, proxy_type: ProxyType, group_id: i32, port: u16) -> Proxy {
    Proxy {
        remark, group: "TestGroup".into(), hostname: "example.com".into(),
        proxy_type, group_id, port, ..Proxy::default()
    }
}

#[test]
fn remove_emoji_explicit_edge_cases() {
    for (inp, expected) in [
        ("", ""), ("x", "x"), ("\u{1F1ED}", "\u{1F1ED}"), ("🇭🇰", "🇭🇰"), ("🇭🇰 HK", "HK"),
    ] {
        assert_eq!(remove_emoji(inp), expected);
    }
    assert!(!remove_emoji("👨‍👩‍👧‍👦").is_empty());
    assert!(remove_emoji("👨‍👩‍👧‍👦 Family").ends_with("Family"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn base64_roundtrip_and_panic_freedom(s in "\\PC*", bytes in prop::collection::vec(any::<u8>(), 0..128)) {
        let enc = base64_encode(&s);
        prop_assert_eq!(base64_decode(&enc, false), s.as_str());
        let uenc = url_safe_base64_encode(&s);
        prop_assert_eq!(url_safe_base64_decode(&uenc), s.as_str());
        let benc = base64_encode_bytes(&bytes);
        let bdec = base64_decode_bytes(&benc, false);
        prop_assert_eq!(bdec.as_slice(), bytes.as_slice());
        let _ = (base64_decode(&s, false), base64_decode(&s, true));
        let lossy = String::from_utf8_lossy(&bytes);
        let _ = (base64_decode(&lossy, false), base64_decode(&lossy, true), base64_decode_bytes(&lossy, true));
    }

    #[test]
    fn urlencode_roundtrip_and_malformed_panic_freedom(s in "\\PC*", bad in url_bad_str()) {
        prop_assert_eq!(url_decode(&url_encode(&s)), s.as_str());
        let _ = (url_decode(&bad), url_decode(&format!("{bad}%")), url_decode(&format!("{bad}%GG+{bad}")));
        let pairs = parse_query_pairs(&bad);
        let _ = (get_url_arg(&bad, "a"), parse_query_pairs(&join_arguments(&pairs)));
    }

    #[test]
    fn tribool_laws_and_parsing(
        a in tribool_strat(), b in tribool_strat(), c in tribool_strat(),
        def_b in any::<bool>(), raw in "\\PC*", n in 2i32..10_000,
    ) {
        prop_assert_eq!(TriBool::parse("true"), TriBool::True);
        prop_assert_eq!(TriBool::parse("false"), TriBool::False);
        prop_assert_eq!(TriBool::parse("1"), TriBool::True);
        prop_assert_eq!(TriBool::parse("0"), TriBool::False);
        prop_assert_eq!(TriBool::parse(&n.to_string()), TriBool::True);
        prop_assert_eq!(TriBool::parse_icase("TrUe"), TriBool::True);
        prop_assert_eq!(TriBool::parse_icase("FaLsE"), TriBool::False);
        let mut x = a;
        let first = x.define(b);
        prop_assert_eq!(first, x.define(b));
        if !b.is_undef() { prop_assert_eq!(first, x.define(c)); }
        if !a.is_undef() { prop_assert_eq!(first, a); }
        prop_assert_eq!(a.get(def_b), a.as_option().unwrap_or(def_b));
        let mut p = TriBool::parse(&raw);
        let _ = TriBool::parse_icase(&raw);
        let before = p;
        let after = p.parse_if_undef("true");
        if !before.is_undef() { prop_assert_eq!(after, before); }
    }

    #[test]
    fn string_helpers_invariants(
        s in "\\PC*", target in any::<char>(), rep in 0usize..32,
        items in prop::collection::vec("[a-zA-Z0-9_]{0,12}", 1..8),
        delim in "[|,;/:]{1,3}", before in any::<bool>(), after in any::<bool>(),
        def_i32 in any::<i32>(), def_u16 in any::<u16>(), def_f64 in -1e100f64..1e100f64,
    ) {
        prop_assert_eq!(split(&s, ""), vec![s.clone()]);
        prop_assert_eq!(replace_all_distinct(&s, "", "x"), s.clone());
        let all_t: String = std::iter::repeat_n(target, rep).collect();
        prop_assert_eq!(trim_of(&all_t, target, true, false), "");
        prop_assert_eq!(trim_of(&all_t, target, false, true), "");
        prop_assert_eq!(trim_of(&all_t, target, true, true), "");
        prop_assert_eq!(split(&join(&items, &delim), &delim), items);
        let tw = trim_whitespace(&s, before, after);
        prop_assert_eq!(trim_whitespace(&tw, before, after), tw);
        let _ = (process_escape_char(&s), process_escape_char(&format!("{s}\\")));
        let _ = (to_i32(&s, def_i32), to_u16(&s, def_u16));
        prop_assert_eq!(to_i32(&def_i32.to_string(), def_i32.wrapping_add(1)), def_i32);
        prop_assert_eq!(to_u16(&def_u16.to_string(), def_u16.wrapping_add(1)), def_u16);
        prop_assert!(to_f64(&s, def_f64).is_finite());
        for bad in ["NaN", "inf", "-inf", "Infinity", "1e999"] {
            prop_assert!(to_f64(bad, def_f64).is_finite());
        }
    }

    #[test]
    fn network_roundtrip_and_panic_freedom(
        octets in any::<[u8; 4]>(), segs in any::<[u16; 8]>(), port in any::<u16>(), raw in "\\PC*",
    ) {
        let v4_s = Ipv4Addr::from(octets).to_string();
        prop_assert!(is_ipv4(&v4_s));
        if octets[0] == 10 || octets[0] == 127 || (octets[0] == 192 && octets[1] == 168) {
            prop_assert!(is_private_ip(&v4_s));
        }
        let v6_s = Ipv6Addr::from(segs).to_string();
        let v6_b = format!("[{v6_s}]");
        prop_assert!(is_ipv6(&v6_s));
        prop_assert!(is_ipv6(&v6_b));
        let _ = (is_ipv4(&raw), is_ipv6(&raw), is_private_ip(&raw), split_host_port(&raw, port));
        for c in [raw.clone(), format!("http://{raw}"), format!("https://{raw}"), format!("http://[{raw}"), format!("https://[::1]:{raw}")] {
            if let Some(p) = parse_url(&c) { prop_assert!(!p.host.is_empty()); }
        }
    }

    #[test]
    fn file_scope_rejects_absolute_and_parent_traversal(pfx in "[a-zA-Z0-9_-]{0,8}", sfx in "\\PC*") {
        let bads = [
            String::new(), format!("/{sfx}"), format!("\\{sfx}"), "..".into(),
            format!("../{sfx}"), format!("{pfx}/../{sfx}"), format!("{pfx}/.."), format!("C:{sfx}"),
        ];
        for b in &bads { prop_assert!(!is_in_scope(b), "expected out of scope: {:?}", b); }
        let safe = format!("a..b/{pfx}");
        prop_assert!(is_in_scope(&safe));
    }

    #[test]
    fn ini_reader_parse_and_serialize_panic_freedom(
        raw in ini_str(), store_any in any::<bool>(), allow_dup in any::<bool>(), store_iso in any::<bool>(),
    ) {
        let mut ini = IniReader::new();
        ini.store_any_line = store_any;
        ini.allow_dup_section_titles = allow_dup;
        ini.store_isolated_line = store_iso;
        if store_iso { ini.isolated_items_section = "iso".into(); }
        let res = ini.parse(&raw);
        let out = ini.to_ini_string();
        if res.is_ok() {
            let mut round = IniReader::new();
            round.allow_dup_section_titles = true;
            round.store_any_line = true;
            let _ = round.parse(&out);
        }
    }

    #[test]
    fn parsers_panic_freedom_on_arbitrary_and_prefixed_uris(body in "\\PC*", pfx in prop::sample::select(URI_PREFIXES)) {
        let mut node = make_proxy("stale".into(), ProxyType::Shadowsocks, 9, 443);
        if !explode(&body, &mut node) { prop_assert_eq!(node.proxy_type, ProxyType::Unknown); }
        let prefixed = format!("{pfx}{body}");
        let _ = explode(&prefixed, &mut node);
        let mut nodes = Vec::new();
        explode_sub(&body, &mut nodes);
        explode_sub(&prefixed, &mut nodes);
        explode_conf_content(&body, &mut nodes);
        explode_conf_content(&prefixed, &mut nodes);
        for m in ["\"version\"", "\"vnext\"", "\"serverSubscribes\"", "\"proxy_apps\"", "\"idInUse\"", "\"ModeFileNameType\""] {
            explode_conf_content(&format!("{{{m}:{body}}}"), &mut nodes);
        }
    }

    #[test]
    fn sub_info_panic_freedom_and_no_nan_inf(
        remark in "\\PC*", pct in percent_str(), amount in amount_str(), expiry in "\\PC{0,24}",
    ) {
        let hdr = format!("Subscription-UserInfo: {remark}\r\nX-Pct: {pct}\r\n");
        let _ = sub_info_to_message(&get_sub_info_from_header(&hdr));
        let node = make_proxy(format!("{remark} {pct} {amount}"), ProxyType::Trojan, 0, 443);
        let sr = vec![
            RegexMatchConfig { match_pattern: ".*".into(), replace: format!("total={pct}&used={amount}"), script: String::new() },
            RegexMatchConfig { match_pattern: ".*".into(), replace: format!("total={pct}&left={amount}"), script: String::new() },
        ];
        let tr = vec![RegexMatchConfig { match_pattern: ".*".into(), replace: format!("left={amount}d"), script: String::new() }];
        prop_assert!(!has_float_sentinel(&get_sub_info_from_nodes(&[node], &sr, &tr)));
        let json = serde_json::json!({"traffic_used": pct, "traffic_total": amount, "expiry": expiry}).to_string();
        let ssd_valid = get_sub_info_from_ssd(&format!("ssd://{}", url_safe_base64_encode(&json)));
        let ssd_raw = get_sub_info_from_ssd(&format!("ssd://{remark}"));
        prop_assert!(!has_float_sentinel(&ssd_valid));
        prop_assert!(!has_float_sentinel(&ssd_raw));
    }

    #[test]
    fn matcher_range_and_apply_panic_freedom(
        spec in "\\PC*", pfx in matcher_pfx(), tail in "\\PC{0,16}",
        target in prop_oneof![Just(i32::MIN), Just(-1), Just(0), Just(1), Just(i32::MAX), any::<i32>()],
        ptype in prop::sample::select(ALL_PROXY_TYPES), port in any::<u16>(),
    ) {
        let _ = match_range(&spec, target);
        prop_assert!(!match_range("", target));
        let (exact, excl, both) = (target.to_string(), format!("!{target}"), format!("{target},!{target}"));
        prop_assert!(match_range(&exact, target));
        prop_assert!(!match_range(&excl, target));
        prop_assert!(!match_range(&both, target));
        let node = make_proxy(tail.clone(), ptype, target, port);
        let _ = (apply_matcher(&spec, &node), apply_matcher(&format!("{pfx}{spec}"), &node), apply_matcher(&format!("{pfx}{spec}!!{tail}"), &node));
        if target >= 0 { prop_assert!(!apply_matcher("!!INSERT=0", &node).0); }
    }

    #[test]
    fn convert_ruleset_panic_freedom_all_types(raw in "\\PC*", rt in prop::sample::select(ALL_RULESET_TYPES)) {
        prop_assert_eq!(convert_ruleset(&raw, RulesetType::Surge), raw.clone());
        let _ = convert_ruleset(&raw, rt);
        let _ = convert_ruleset(&format!("payload:\n{raw}"), rt);
        let _ = convert_ruleset(&format!("payload:\n  - '{raw}'\n[]\n"), rt);
        let _ = convert_ruleset(&format!("[]\nhost,{raw},DIRECT\nip6-cidr,{raw},DIRECT\n"), rt);
    }

    #[test]
    fn nodemanip_utf8_safety_and_sequential_ids(
        remarks in prop::collection::vec(emoji_str(), 0..16),
        rule in "\\PC{0,24}", gid in any::<i32>(), sort_flag in any::<bool>(),
    ) {
        for r in &remarks {
            let once = remove_emoji(r);
            let _ = remove_emoji(&once);
            prop_assert_eq!(once.is_empty(), r.trim().is_empty());
        }
        let mut nodes: Vec<Proxy> = remarks.into_iter().enumerate()
            .map(|(i, r)| make_proxy(r, ALL_PROXY_TYPES[i % ALL_PROXY_TYPES.len()], gid, i as u16))
            .collect();
        let excludes = if rule.is_empty() { vec![] } else { vec![rule.clone()] };
        filter_nodes(&mut nodes, &excludes, &[], gid);
        for (idx, n) in nodes.iter().enumerate() {
            prop_assert_eq!(n.id, idx as u32);
            prop_assert_eq!(n.group_id, gid);
        }
        let ext = ExtraSettings {
            remove_emoji: true, add_emoji: true, sort_flag,
            rename_array: vec![RegexMatchConfig { match_pattern: rule, replace: "$1".into(), script: String::new() }],
            emoji_array: vec![RegexMatchConfig { match_pattern: "!!TYPE=ANYTLS!!.*".into(), replace: "🇭🇰".into(), script: String::new() }],
            ..ExtraSettings::default()
        };
        let len_before = nodes.len();
        preprocess_nodes(&mut nodes, &ext);
        prop_assert_eq!(nodes.len(), len_before);
        if sort_flag { prop_assert!(nodes.windows(2).all(|w| w[0].remark <= w[1].remark)); }
    }
}
