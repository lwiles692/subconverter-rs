//! Outbound HTTP fetcher (`reqwest` + `rustls-tls`), `data:` URI decoder, and cache.
//!
//! Replaces C++ libcurl global state and spin-`RWLock` disk cache with a
//! thread-safe in-memory [`FetchCache`] and TLS-verifying `reqwest` clients
//! (fixing C++ `CURLOPT_SSL_VERIFYPEER = 0` and `CURLOPT_SSL_VERIFYHOST = 0`).

mod rulesets;

pub use rulesets::{refresh_ruleset_list, refresh_rulesets};

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::RwLock;

use crate::utils::base64::url_safe_base64_decode;
use crate::utils::file::file_get;
use crate::utils::network::is_http_url;
use crate::utils::urlencode::url_decode;

const REQUEST_TIMEOUT_SECS: u64 = 15;
const MAX_REDIRECTS: usize = 20;
const DEFAULT_MAX_DOWNLOAD_SIZE: usize = 1_048_576;

/// Thread-safe in-memory response cache entry.
#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub body: String,
    pub headers: HashMap<String, String>,
    pub expires_at: Instant,
}

/// Thread-safe cache replacing C++ spin-`RWLock` disk cache.
#[derive(Debug, Clone, Default)]
pub struct FetchCache {
    pub entries: Arc<RwLock<HashMap<String, CacheEntry>>>,
}

impl FetchCache {
    /// Clears all cached entries.
    pub async fn flush(&self) {
        self.entries.write().await.clear();
    }

    /// Returns a fresh cached `(body, headers)` pair if present and unexpired.
    pub async fn get_fresh(&self, key: &str) -> Option<(String, HashMap<String, String>)> {
        let map = self.entries.read().await;
        let entry = map.get(key)?;
        if Instant::now() <= entry.expires_at {
            Some((entry.body.clone(), entry.headers.clone()))
        } else {
            None
        }
    }

    /// Returns any cached `(body, headers)` pair regardless of TTL expiry.
    pub async fn get_stale(&self, key: &str) -> Option<(String, HashMap<String, String>)> {
        let map = self.entries.read().await;
        let entry = map.get(key)?;
        Some((entry.body.clone(), entry.headers.clone()))
    }

    /// Stores a response entry with the given TTL in seconds.
    pub async fn insert(&self, key: String, body: String, headers: HashMap<String, String>, ttl: i32) {
        if ttl <= 0 {
            return;
        }
        let expires_at = Instant::now() + Duration::from_secs(ttl as u64);
        self.entries.write().await.insert(
            key,
            CacheEntry {
                body,
                headers,
                expires_at,
            },
        );
    }
}

/// Parameters controlling an outbound HTTP fetch via [`fetch_with_headers`].
#[derive(Debug, Clone)]
pub struct FetchOptions<'a> {
    pub proxy: &'a str,
    pub cache_ttl: i32,
    pub scope_limit: bool,
    pub max_size: usize,
    pub serve_cache_on_fail: bool,
    pub request_headers: Option<&'a BTreeMap<String, String>>,
    pub cache: Option<&'a FetchCache>,
}

impl<'a> FetchOptions<'a> {
    /// Constructs default fetch options matching C++ `webGet` limits.
    pub fn new(proxy: &'a str, cache_ttl: i32, scope_limit: bool) -> Self {
        Self {
            proxy,
            cache_ttl,
            scope_limit,
            max_size: DEFAULT_MAX_DOWNLOAD_SIZE,
            serve_cache_on_fail: false,
            request_headers: None,
            cache: None,
        }
    }
}

/// Resolves `"NONE"`, `"SYSTEM"`, or an explicit proxy URL.
///
/// For `"SYSTEM"`, inspects standard proxy environment variables without
/// invoking external OS commands.
pub fn parse_proxy(source: &str) -> String {
    match source.trim() {
        "" | "NONE" => String::new(),
        "SYSTEM" => resolve_system_proxy(),
        other => other.to_string(),
    }
}

fn resolve_system_proxy() -> String {
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(val) = std::env::var(key) {
            if !val.trim().is_empty() {
                return val;
            }
        }
    }
    String::new()
}

/// Decodes a `data:` URI (`data:[<mediatype>][;base64],<data>`) with zero network I/O.
///
/// # Example
///
/// ```
/// use subconverter_rs::server::webget::data_get;
///
/// assert_eq!(data_get("data:text/plain;base64,aGVsbG8="), "hello");
/// assert_eq!(data_get("data:text/plain,hello%20world"), "hello world");
/// assert_eq!(data_get("https://example.com"), "");
/// ```
pub fn data_get(uri: &str) -> String {
    if !uri
        .as_bytes()
        .get(..5)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"data:"))
    {
        return String::new();
    }
    let Some((meta, payload)) = uri.split_once(',') else {
        return String::new();
    };
    if payload.is_empty() {
        return String::new();
    }
    let decoded = url_decode(payload);
    if meta.to_ascii_lowercase().ends_with(";base64") {
        url_safe_base64_decode(&decoded)
    } else {
        decoded
    }
}

/// Fetches a `data:` URI, local file (respecting `scope_limit`), or HTTP(S) URL.
///
/// Returns only the response body; use [`fetch_with_headers`] when response
/// headers such as `Subscription-UserInfo` are needed.
pub async fn fetch_file(
    path: &str,
    proxy: &str,
    cache_ttl: i32,
    scope_limit: bool,
    cache: Option<&FetchCache>,
) -> String {
    let mut opts = FetchOptions::new(proxy, cache_ttl, scope_limit);
    opts.cache = cache;
    fetch_with_headers(path, &opts).await.0
}

async fn lookup_cache(cache: Option<&FetchCache>, key: &str, stale: bool) -> Option<(String, HashMap<String, String>)> {
    let c = cache?;
    if stale {
        c.get_stale(key).await
    } else {
        c.get_fresh(key).await
    }
}

/// Fetches `path` and returns `(body, lowercased_response_headers)`.
///
/// Uses TLS certificate verification via `rustls-tls`, keys the cache by URL,
/// resolved proxy, and effective `User-Agent`, and enforces `opts.max_size`
/// while streaming chunks.
pub async fn fetch_with_headers(
    path: &str,
    opts: &FetchOptions<'_>,
) -> (String, HashMap<String, String>) {
    if path.is_empty() {
        return (String::new(), HashMap::new());
    }
    if path
        .as_bytes()
        .get(..5)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"data:"))
    {
        return (data_get(path), HashMap::new());
    }
    if !is_http_url(path) {
        return (file_get(path, opts.scope_limit), HashMap::new());
    }
    let resolved_proxy = parse_proxy(opts.proxy);
    let cache_key = build_cache_key(path, &resolved_proxy, opts.request_headers);
    if opts.cache_ttl > 0 {
        if let Some(hit) = lookup_cache(opts.cache, &cache_key, false).await {
            return hit;
        }
    }
    match http_get(path, &resolved_proxy, opts).await {
        Ok((body, headers)) => {
            if opts.cache_ttl > 0 {
                if let Some(cache) = opts.cache {
                    cache.insert(cache_key, body.clone(), headers.clone(), opts.cache_ttl).await;
                }
            }
            (body, headers)
        }
        Err(err) => {
            tracing::warn!(url = path, error = %err, "outbound fetch failed");
            if opts.serve_cache_on_fail && opts.cache_ttl > 0 {
                if let Some(stale) = lookup_cache(opts.cache, &cache_key, true).await {
                    return stale;
                }
            }
            (String::new(), HashMap::new())
        }
    }
}

fn default_user_agent() -> String {
    format!("subconverter/{} reqwest/0.12", crate::VERSION)
}

fn effective_user_agent<'a>(
    request_headers: Option<&'a BTreeMap<String, String>>,
) -> Cow<'a, str> {
    if let Some(hdrs) = request_headers {
        if let Some((_, val)) = hdrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        {
            return Cow::Borrowed(val.as_str());
        }
    }
    Cow::Owned(default_user_agent())
}

fn build_cache_key(
    path: &str,
    resolved_proxy: &str,
    request_headers: Option<&BTreeMap<String, String>>,
) -> String {
    let ua = effective_user_agent(request_headers);
    format!("{path}\0{resolved_proxy}\0{ua}")
}

fn is_blocked_req_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host" | "accept" | "accept-encoding" | "content-length" | "connection" | "transfer-encoding"
    ) || lower.starts_with("local_")
        || lower.starts_with("remote_")
}

fn build_http_client(resolved_proxy: &str) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS));
    if !resolved_proxy.is_empty() && !resolved_proxy.starts_with("cors:") {
        let proxy = reqwest::Proxy::all(resolved_proxy)
            .map_err(|e| format!("invalid proxy '{resolved_proxy}': {e}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

fn attach_headers(
    mut req: reqwest::RequestBuilder,
    cors_mode: bool,
    request_headers: Option<&BTreeMap<String, String>>,
) -> reqwest::RequestBuilder {
    if let Some(hdrs) = request_headers {
        for (k, v) in hdrs {
            if is_blocked_req_header(k) || k.eq_ignore_ascii_case("user-agent") {
                continue;
            }
            req = req.header(k.as_str(), v.as_str());
        }
    }
    req = req.header("User-Agent", effective_user_agent(request_headers).as_ref());
    if cors_mode {
        req = req.header("X-Requested-With", format!("subconverter {}", crate::VERSION));
    }
    req.header("SubConverter-Request", "1")
        .header("SubConverter-Version", crate::VERSION)
}

async fn read_body_limited(resp: &mut reqwest::Response, max_size: usize) -> Result<String, String> {
    if max_size > 0 {
        if let Some(len) = resp.content_length() {
            if len > max_size as u64 {
                return Err(format!("response content-length {len} exceeds limit"));
            }
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if max_size > 0 && buf.len().saturating_add(chunk.len()) > max_size {
            return Err("response body exceeds max_allowed_download_size".to_string());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

async fn http_get(
    url: &str,
    resolved_proxy: &str,
    opts: &FetchOptions<'_>,
) -> Result<(String, HashMap<String, String>), String> {
    let client = build_http_client(resolved_proxy)?;
    let (target_url, cors_mode) = match resolved_proxy.strip_prefix("cors:") {
        Some(prefix) => (format!("{prefix}{url}"), true),
        None => (url.to_string(), false),
    };
    let req = attach_headers(client.get(&target_url), cors_mode, opts.request_headers);
    let mut resp = req.send().await.map_err(|e| e.to_string())?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("unexpected HTTP status {}", resp.status()));
    }
    let mut headers = HashMap::new();
    for (k, v) in resp.headers() {
        if let Ok(val) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
        }
    }
    let body = read_body_limited(&mut resp, opts.max_size).await?;
    Ok((body, headers))
}
