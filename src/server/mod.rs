//! Thread-safe `axum` HTTP server, outbound fetcher, and CLI generator.

pub mod endpoints_misc;
pub mod endpoints_sub;
pub mod generator_cli;
pub mod webget;

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request};
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use tokio::sync::RwLock;
use tower_http::services::ServeDir;

use crate::config::Settings;
use crate::error::{SubError, SubResult};
use crate::utils::urlencode::{join_arguments, parse_query_pairs};

/// Shared server state protected by an async `RwLock` (zero C++ global data races).
#[derive(Debug)]
pub struct AppState {
    pub settings: Arc<Settings>,
    pub cache: webget::FetchCache,
}

impl AppState {
    /// Creates a new [`AppState`] initialized with `settings`.
    pub fn new(settings: Settings) -> Self {
        Self {
            settings: Arc::new(settings),
            cache: webget::FetchCache::default(),
        }
    }
}

/// Shared handle cloned across `axum` worker tasks.
pub type SharedState = Arc<RwLock<AppState>>;

const BUILTIN_ROUTES: &[&str] = &[
    "/version",
    "/refreshrules",
    "/readconf",
    "/updateconf",
    "/flushcache",
    "/sub",
    "/sub2clashr",
    "/surge2clash",
    "/getruleset",
    "/getprofile",
    "/render",
    "/get",
    "/getlocal",
];

async fn server_middleware(req: Request, next: Next) -> Response {
    if req.headers().contains_key("SubConverter-Request") {
        let mut resp = (StatusCode::INTERNAL_SERVER_ERROR, "Loop request detected!").into_response();
        resp.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        return resp;
    }
    let client_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string());
    let req_allow_hdrs = req
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .cloned();
    let is_options = req.method() == Method::OPTIONS;

    let mut resp = if is_options {
        let mut r = StatusCode::OK.into_response();
        r.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET,HEAD,POST,OPTIONS"),
        );
        r.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            req_allow_hdrs
                .clone()
                .unwrap_or_else(|| HeaderValue::from_static("Content-Type,Authorization")),
        );
        r
    } else {
        next.run(req).await
    };

    let hdrs = resp.headers_mut();
    let server_val = format!("subconverter/{}", crate::VERSION);
    if let Ok(val) = HeaderValue::from_str(&server_val) {
        hdrs.insert(header::SERVER, val);
    }
    if let Some(ip) = client_ip {
        if let Ok(val) = HeaderValue::from_str(&ip) {
            hdrs.insert(HeaderName::from_static("x-client-ip"), val);
        }
    }
    if let Some(allow) = req_allow_hdrs {
        hdrs.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, allow);
    }
    hdrs.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    resp
}

fn build_alias_location(target: &str, raw_query: Option<&str>) -> String {
    let pairs = raw_query.map(parse_query_pairs).unwrap_or_default();
    if pairs.is_empty() {
        return target.to_string();
    }
    let sep = if target.contains('?') { '&' } else { '?' };
    format!("{target}{sep}{}", join_arguments(&pairs))
}

fn register_aliases(
    mut router: Router<SharedState>,
    aliases: &BTreeMap<String, String>,
) -> Router<SharedState> {
    let reserved: HashSet<&str> = BUILTIN_ROUTES.iter().copied().collect();
    for (alias_path, target_url) in aliases {
        if !alias_path.starts_with('/') || reserved.contains(alias_path.as_str()) {
            continue;
        }
        let target = target_url.clone();
        router = router.route(
            alias_path,
            get(move |req: Request| {
                let target = target.clone();
                async move {
                    let loc = build_alias_location(&target, req.uri().query());
                    let mut resp = StatusCode::FOUND.into_response();
                    if let Ok(val) = HeaderValue::from_str(&loc) {
                        resp.headers_mut().insert(header::LOCATION, val);
                    }
                    resp
                }
            }),
        );
    }
    router
}

/// Builds the full `axum::Router` for unit/integration testing and serving.
pub fn build_router(state: SharedState) -> Router {
    let (api_mode, aliases, serve_root) = match state.try_read() {
        Ok(guard) => (
            guard.settings.api_mode,
            guard.settings.aliases.clone(),
            guard.settings.serve_file_root.clone(),
        ),
        Err(_) => (true, BTreeMap::new(), String::new()),
    };

    let mut router = Router::new()
        .route("/version", get(endpoints_misc::version))
        .route("/refreshrules", get(endpoints_misc::refreshrules))
        .route("/readconf", get(endpoints_misc::readconf))
        .route("/updateconf", post(endpoints_misc::updateconf))
        .route("/flushcache", get(endpoints_misc::flushcache))
        .route(
            "/sub",
            get(endpoints_sub::sub_get).head(endpoints_sub::sub_head),
        )
        .route("/sub2clashr", get(endpoints_sub::sub2clashr))
        .route("/surge2clash", get(endpoints_sub::surge2clash))
        .route("/getruleset", get(endpoints_misc::getruleset))
        .route("/getprofile", get(endpoints_sub::getprofile))
        .route("/render", get(endpoints_misc::render));

    if !api_mode {
        router = router
            .route("/get", get(endpoints_misc::get_url))
            .route("/getlocal", get(endpoints_misc::get_local));
    }

    router = register_aliases(router, &aliases);
    if !serve_root.is_empty() {
        router = router.fallback_service(ServeDir::new(serve_root));
    }
    router
        .layer(middleware::from_fn(server_middleware))
        .with_state(state)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    tracing::info!("shutdown signal received; draining active connections");
}

/// Runs the HTTP server until `SIGINT`/`SIGTERM` using async-signal-safe shutdown.
pub async fn run_server(state: SharedState) -> SubResult<()> {
    let (addr, port) = {
        let guard = state.read().await;
        (guard.settings.listen_address.clone(), guard.settings.listen_port)
    };
    let bind_addr = format!("{addr}:{port}");
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .map_err(SubError::Io)?;
    tracing::info!("Startup completed. Serving HTTP @ http://{bind_addr}");
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(SubError::Io)
}
