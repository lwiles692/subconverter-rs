//! Integration tests for the `axum` HTTP server routes, middleware, security guards,
//! mock-upstream conversion pipeline, and `data_get`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use reqwest::redirect::Policy;
use reqwest::Client;
use subconverter_rs::config::Settings;
use subconverter_rs::server::webget::{data_get, fetch_with_headers, FetchCache, FetchOptions};
use subconverter_rs::server::{build_router, AppState};
use subconverter_rs::utils::base64::url_safe_base64_encode;
use subconverter_rs::utils::urlencode::url_encode;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

async fn spawn_mock_upstream() -> String {
    let sub_uri = fs::read_to_string(fixture_path("sub_all_protocols_uri.txt")).unwrap();
    let surge_conf = format!(
        "{}\n[Proxy Group]\nProxy = select, HK SS Surge\n[Rule]\nFINAL,Proxy\n",
        fs::read_to_string(fixture_path("sub_surge.conf")).unwrap()
    );
    let clash_base = "port: 7890\nmode: rule\nrules:\n  - DOMAIN,keep.test,DIRECT\n".to_string();
    let rules = "DOMAIN,a.example.com\nDOMAIN-SUFFIX,b.example.com\nIP-CIDR,1.2.3.0/24,no-resolve\nIP-CIDR6,2001:db8::/32,no-resolve\nPROCESS-NAME,curl\n".to_string();

    let app = Router::new()
        .route(
            "/sub-feed",
            get(move || {
                let body = sub_uri.clone();
                async move {
                    let mut resp = (StatusCode::OK, body).into_response();
                    resp.headers_mut().insert(
                        "Subscription-UserInfo",
                        HeaderValue::from_static("upload=10; download=20; total=100; expire=2208988800"),
                    );
                    resp
                }
            }),
        )
        .route(
            "/surge-feed",
            get(move || {
                let body = surge_conf.clone();
                async move { (StatusCode::OK, body) }
            }),
        )
        .route(
            "/clash-base.yml",
            get(move || {
                let body = clash_base.clone();
                async move { (StatusCode::OK, body) }
            }),
        )
        .route(
            "/rules.list",
            get(move || {
                let body = rules.clone();
                async move { (StatusCode::OK, body) }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

async fn spawn_app(settings: Settings) -> String {
    let state = Arc::new(RwLock::new(AppState::new(settings)));
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn no_redirect_client() -> Client {
    Client::builder().redirect(Policy::none()).build().unwrap()
}

#[tokio::test]
async fn version_alias_options_loop_guard_and_api_mode_hiding() {
    let tmp = tempfile::tempdir().unwrap();
    let tpl_dir = tmp.path().join("tpl");
    fs::create_dir_all(&tpl_dir).unwrap();
    fs::write(tpl_dir.join("hello.tpl"), "hi={{ request.name }}").unwrap();
    let outside = tmp.path().join("secret.tpl");
    fs::write(&outside, "SECRET").unwrap();
    let pref_file = tmp.path().join("pref.ini");
    fs::write(
        &pref_file,
        "[common]\napi_mode=true\napi_access_token=master\n[server]\nlisten=127.0.0.1\nport=25500\n",
    )
    .unwrap();

    let mut s = Settings {
        api_mode: true,
        access_token: "master".into(),
        template_path: tpl_dir.to_str().unwrap().into(),
        pref_path: pref_file.to_str().unwrap().into(),
        ..Settings::default()
    };
    s.aliases.insert("/v".into(), "/version".into());

    let base = spawn_app(s).await;
    let client = no_redirect_client();

    // /version + Server/CORS headers.
    let r = client.get(format!("{base}/version")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().get(header::SERVER).is_some());
    assert!(r
        .text()
        .await
        .unwrap()
        .contains(&format!("subconverter {}", subconverter_rs::VERSION)));

    // /v 302 alias redirect.
    let alias = client.get(format!("{base}/v?foo=1")).send().await.unwrap();
    assert_eq!(alias.status(), StatusCode::FOUND);
    assert_eq!(alias.headers().get(header::LOCATION).unwrap(), "/version?foo=1");

    // OPTIONS preflight.
    let opt = client.request(reqwest::Method::OPTIONS, format!("{base}/sub")).send().await.unwrap();
    assert_eq!(opt.status(), StatusCode::OK);
    assert!(opt.headers().get(header::ACCESS_CONTROL_ALLOW_METHODS).is_some());

    // Loop detection header -> 500.
    let loop_resp = client
        .get(format!("{base}/version"))
        .header("SubConverter-Request", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(loop_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // api_mode=true hides /get and /getlocal.
    assert_eq!(client.get(format!("{base}/get?url=http://127.0.0.1")).send().await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(client.get(format!("{base}/getlocal?path=x")).send().await.unwrap().status(), StatusCode::NOT_FOUND);

    // /getprofile auth-before-oracle: wrong token -> 403 even on missing file; master -> 404.
    let gp_bad = client.get(format!("{base}/getprofile?name=missing.ini&token=wrong")).send().await.unwrap();
    assert_eq!(gp_bad.status(), StatusCode::FORBIDDEN);
    let gp_master = client.get(format!("{base}/getprofile?name=missing.ini&token=master")).send().await.unwrap();
    assert_eq!(gp_master.status(), StatusCode::NOT_FOUND);

    // /render valid template, traversal rejected, and empty template_path rejected.
    let ok_tpl = tpl_dir.join("hello.tpl");
    let r_ok = client
        .get(format!("{base}/render?path={}&name=rust", url_encode(ok_tpl.to_str().unwrap())))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    assert_eq!(r_ok.text().await.unwrap(), "hi=rust");

    let r_trav = client
        .get(format!("{base}/render?path={}", url_encode(outside.to_str().unwrap())))
        .send()
        .await
        .unwrap();
    assert_eq!(r_trav.status(), StatusCode::NOT_FOUND);

    // Empty template_path rejects /render.
    let empty_tpl_settings = Settings {
        template_path: String::new(),
        ..Settings::default()
    };
    let empty_base = spawn_app(empty_tpl_settings).await;
    let r_empty = client
        .get(format!("{empty_base}/render?path={}", url_encode(ok_tpl.to_str().unwrap())))
        .send()
        .await
        .unwrap();
    assert_eq!(r_empty.status(), StatusCode::NOT_FOUND);

    // Admin endpoints: /refreshrules, /readconf, /updateconf, /flushcache.
    assert_eq!(client.get(format!("{base}/refreshrules?token=bad")).send().await.unwrap().status(), StatusCode::FORBIDDEN);
    assert_eq!(client.get(format!("{base}/refreshrules?token=master")).send().await.unwrap().status(), StatusCode::OK);
    assert_eq!(client.get(format!("{base}/readconf?token=master")).send().await.unwrap().status(), StatusCode::OK);
    assert_eq!(client.get(format!("{base}/flushcache?token=bad")).send().await.unwrap().status(), StatusCode::FORBIDDEN);
    assert_eq!(client.get(format!("{base}/flushcache?token=master")).send().await.unwrap().status(), StatusCode::OK);

    let upd = client
        .post(format!("{base}/updateconf?type=direct&token=master"))
        .body("[common]\napi_mode=true\napi_access_token=master\n[server]\nlisten=127.0.0.1\nport=25501\n")
        .send()
        .await
        .unwrap();
    assert_eq!(upd.status(), StatusCode::OK);
    let upd_bad_type = client
        .post(format!("{base}/updateconf?type=unknown&token=master"))
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(upd_bad_type.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn sub_head_converters_redos_blacklist_and_getruleset_types() {
    let upstream = spawn_mock_upstream().await;
    let s = Settings {
        api_mode: false,
        clash_base: format!("{upstream}/clash-base.yml"),
        enable_rule_gen: true,
        update_interval: 7200,
        ..Settings::default()
    };

    let base = spawn_app(s).await;
    let client = no_redirect_client();
    let feed = url_encode(&format!("{upstream}/sub-feed"));

    // GET /sub with sanitized Content-Disposition, Subscription-UserInfo, profile-update-interval.
    let sub = client
        .get(format!("{base}/sub?target=clash&new_name=true&url={feed}&filename=my%22bad%0D%0A.yml&interval=3600"))
        .send()
        .await
        .unwrap();
    assert_eq!(sub.status(), StatusCode::OK);
    assert_eq!(sub.headers().get("subscription-userinfo").unwrap(), "upload=10; download=20; total=100; expire=2208988800");
    assert_eq!(sub.headers().get("profile-update-interval").unwrap(), "1");
    let cd = sub.headers().get(header::CONTENT_DISPOSITION).unwrap().to_str().unwrap();
    assert!(!cd.contains('\r') && !cd.contains('\n'));
    assert!(sub.text().await.unwrap().contains("proxies:"));

    // HEAD /sub returns headers with empty body.
    let head = client
        .head(format!("{base}/sub?target=clash&url={feed}"))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert!(head.headers().get("subscription-userinfo").is_some());
    assert!(head.bytes().await.unwrap().is_empty());

    // target=auto via User-Agent.
    let auto_r = client
        .get(format!("{base}/sub?target=auto&url={feed}"))
        .header(header::USER_AGENT, "ClashForAndroid/2.5.12")
        .send()
        .await
        .unwrap();
    assert_eq!(auto_r.status(), StatusCode::OK);
    assert!(auto_r.text().await.unwrap().contains("proxies:"));

    // ReDoS blacklisted regex -> HTTP 400.
    let redos = client
        .get(format!("{base}/sub?target=clash&url={feed}&include={}", url_encode("(a+)+$")))
        .send()
        .await
        .unwrap();
    assert_eq!(redos.status(), StatusCode::BAD_REQUEST);

    // /sub2clashr and /surge2clash.
    let s2c = client
        .get(format!("{base}/sub2clashr?sublink={feed}"))
        .send()
        .await
        .unwrap();
    assert_eq!(s2c.status(), StatusCode::OK);
    let s2c_body = s2c.text().await.unwrap();
    assert!(s2c_body.contains("Proxy:") || s2c_body.contains("proxies:"));

    let surge_feed = url_encode(&format!("{upstream}/surge-feed"));
    let sg2c = client
        .get(format!("{base}/surge2clash?link={surge_feed}"))
        .send()
        .await
        .unwrap();
    assert_eq!(sg2c.status(), StatusCode::OK);
    let sg2c_body = sg2c.text().await.unwrap();
    assert!(sg2c_body.contains("HK SS Surge"));

    // /getruleset types 1..6.
    let rs_url = url_safe_base64_encode(&format!("{upstream}/rules.list"));
    let grp = url_safe_base64_encode("PROXY");
    for t in 1..=6 {
        let r = client
            .get(format!("{base}/getruleset?type={t}&url={rs_url}&group={grp}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK, "getruleset type={t}");
        let body = r.text().await.unwrap();
        assert!(!body.trim().is_empty(), "empty getruleset body for type={t}");
        if matches!(t, 3 | 4 | 6) {
            assert!(body.starts_with("payload:\n"), "type={t}: {body}");
        }
    }

    // api_mode=false registers /get and /getlocal.
    let get_bad = client.get(format!("{base}/get?url=ftp://invalid")).send().await.unwrap();
    assert_eq!(get_bad.status(), StatusCode::BAD_REQUEST);
    let get_local = client.get(format!("{base}/getlocal?path=../etc/passwd")).send().await.unwrap();
    assert_eq!(get_local.status(), StatusCode::OK);
    assert!(get_local.text().await.unwrap().is_empty());

    // data_get unit checks.
    assert_eq!(data_get("data:text/plain;base64,aGVsbG8="), "hello");
    assert_eq!(data_get("data:text/plain,hello%20world"), "hello world");
    assert_eq!(data_get("data:text/plain,"), "");
    assert_eq!(data_get("data:missing-comma"), "");
    assert_eq!(data_get("https://example.com"), "");
}

#[tokio::test]
async fn fetch_cache_isolates_entries_by_effective_user_agent() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_route = Arc::clone(&hits);
    let app = Router::new().route(
        "/echo-ua",
        get(move |headers: HeaderMap| {
            let hits = Arc::clone(&hits_route);
            async move {
                let count = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let ua = headers
                    .get(header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                (StatusCode::OK, format!("ua={ua};hit={count}"))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/echo-ua", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cache = FetchCache::default();
    let mut curl_upper = BTreeMap::new();
    curl_upper.insert("User-Agent".to_string(), "curl/8.0".to_string());
    let mut curl_lower = BTreeMap::new();
    curl_lower.insert("user-agent".to_string(), "curl/8.0".to_string());
    let mut surge_hdrs = BTreeMap::new();
    surge_hdrs.insert("User-Agent".to_string(), "Surge iOS/3464".to_string());
    let default_ua = format!("subconverter/{} reqwest/0.12", subconverter_rs::VERSION);
    let mut explicit_default = BTreeMap::new();
    explicit_default.insert("User-Agent".to_string(), default_ua.clone());

    fn make_opts<'a>(
        cache: &'a FetchCache,
        hdrs: Option<&'a BTreeMap<String, String>>,
    ) -> FetchOptions<'a> {
        FetchOptions {
            proxy: "",
            cache_ttl: 60,
            scope_limit: true,
            max_size: 1024 * 1024,
            serve_cache_on_fail: false,
            request_headers: hdrs,
            cache: Some(cache),
        }
    }

    // First fetch with curl/8.0 populates its own cache entry.
    let (body1, _) = fetch_with_headers(&url, &make_opts(&cache, Some(&curl_upper))).await;
    assert_eq!(body1, "ua=curl/8.0;hit=1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Same UA with different header key casing hits the same cache entry.
    let (body2, _) = fetch_with_headers(&url, &make_opts(&cache, Some(&curl_lower))).await;
    assert_eq!(body2, "ua=curl/8.0;hit=1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // Different UA misses cache and gets its own upstream response.
    let (body3, _) = fetch_with_headers(&url, &make_opts(&cache, Some(&surge_hdrs))).await;
    assert_eq!(body3, "ua=Surge iOS/3464;hit=2");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Original curl/8.0 cache entry remains intact (no cross-UA cache poisoning).
    let (body4, _) = fetch_with_headers(&url, &make_opts(&cache, Some(&curl_upper))).await;
    assert_eq!(body4, "ua=curl/8.0;hit=1");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // Omitting request_headers uses default subconverter UA and shares cache with explicit default UA.
    let (body5, _) = fetch_with_headers(&url, &make_opts(&cache, None)).await;
    assert_eq!(body5, format!("ua={default_ua};hit=3"));
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    let (body6, _) = fetch_with_headers(&url, &make_opts(&cache, Some(&explicit_default))).await;
    assert_eq!(body6, format!("ua={default_ua};hit=3"));
    assert_eq!(hits.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn sub_endpoint_cache_does_not_poison_across_user_agents() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_route = Arc::clone(&hits);
    let app = Router::new()
        .route(
            "/ua-sub",
            get(move |headers: HeaderMap| {
                let hits = Arc::clone(&hits_route);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let ua = headers
                        .get(header::USER_AGENT)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if ua.starts_with("Surge") {
                        let body = "[Proxy]\nSS-Only = ss, ss.example.com, 8388, encrypt-method=aes-256-gcm, password=secret\n";
                        (StatusCode::OK, body)
                    } else {
                        let body = concat!(
                            "ss://YWVzLTI1Ni1nY206c2VjcmV0@ss.example.com:8388#SS-Only\n",
                            "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443",
                            "?security=reality&encryption=none&type=tcp&flow=xtls-rprx-vision",
                            "&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01020304",
                            "&sni=sni.example.com&fp=chrome#VLESS-Node\n"
                        );
                        (StatusCode::OK, body)
                    }
                }
            }),
        )
        .route(
            "/surge-base.conf",
            get(|| async { (StatusCode::OK, "[General]\nloglevel = notify\n") }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let s = Settings {
        api_mode: false,
        cache_subscription: 60,
        surge_base: format!("{upstream}/surge-base.conf"),
        ..Settings::default()
    };
    let base = spawn_app(s).await;
    let client = no_redirect_client();
    let sub_url = format!(
        "{base}/sub?target=surge&ver=6&url={}",
        url_encode(&format!("{upstream}/ua-sub"))
    );

    // 1. Non-Surge UA receives VLESS + SS nodes and caches under its UA key.
    let resp_curl_1 = client
        .get(&sub_url)
        .header(header::USER_AGENT, "curl/8.0")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_curl_1.status(), StatusCode::OK);
    let body_curl_1 = resp_curl_1.text().await.unwrap();
    assert!(body_curl_1.contains("VLESS-Node = vless,"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Surge UA immediately afterwards must NOT hit curl's cache entry.
    let resp_surge = client
        .get(&sub_url)
        .header(header::USER_AGENT, "Surge iOS/3464")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_surge.status(), StatusCode::OK);
    let body_surge = resp_surge.text().await.unwrap();
    assert!(body_surge.contains("SS-Only = ss,"));
    assert!(!body_surge.contains("VLESS-Node = vless,"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 3. Subsequent curl request still hits its own cached VLESS response (not poisoned by Surge).
    let resp_curl_2 = client
        .get(&sub_url)
        .header(header::USER_AGENT, "curl/8.0")
        .send()
        .await
        .unwrap();
    assert_eq!(resp_curl_2.status(), StatusCode::OK);
    let body_curl_2 = resp_curl_2.text().await.unwrap();
    assert!(body_curl_2.contains("VLESS-Node = vless,"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}
