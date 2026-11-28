use crate::routes::{self, SharedState};
use crate::solana::{decode_pubkey, SYSTEM_PROGRAM_ID_STR};
use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request};
use axum::http::header::{
    HeaderName, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER,
};
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

/// Maximum allowed HTTP request body size (64 KiB).
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Default sliding-window rate limit for POST `/api/*` endpoints per client IP.
pub const DEFAULT_RATE_LIMIT_MAX_REQUESTS: usize = 60;
pub const DEFAULT_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

/// Maximum distinct client keys kept in memory before pruning expired entries.
const MAX_RATE_LIMIT_KEYS: usize = 4_096;

/// Content-Security-Policy applied to all responses.
/// Scripts are strictly restricted to `'self'` and inline scripts (zero external CDNs).
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self' data: blob:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";

/// Validate a required pubkey environment variable, rejecting missing, invalid, or
/// all-zero (`11111111111111111111111111111111`) placeholder values.
pub fn validate_required_pubkey_env(
    var_name: &str,
    raw: Option<&str>,
) -> Result<[u8; 32], String> {
    let val = raw
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{var_name} environment variable must be set (cannot be empty)"))?;

    if val == SYSTEM_PROGRAM_ID_STR {
        return Err(format!(
            "{var_name} is still set to placeholder '{SYSTEM_PROGRAM_ID_STR}'; configure a real pubkey"
        ));
    }

    let decoded = decode_pubkey(val).map_err(|e| format!("invalid {var_name}: {e}"))?;
    if decoded == [0u8; 32] {
        return Err(format!(
            "{var_name} cannot be the all-zero placeholder pubkey; configure a real pubkey"
        ));
    }

    Ok(decoded)
}

/// Build a `CorsLayer` from optional `ALLOWED_ORIGINS` env value.
/// - When `None` or empty: same-origin default (no `Access-Control-Allow-Origin` header granted).
/// - When `"*"`: explicitly allows any origin.
/// - Otherwise: comma-separated list of allowed origin URLs.
pub fn build_cors_layer(allowed_origins_env: Option<&str>) -> Result<CorsLayer, String> {
    let methods = [Method::GET, Method::POST, Method::OPTIONS];
    let headers = [CONTENT_TYPE, AUTHORIZATION, ACCEPT];

    let trimmed = allowed_origins_env.map(str::trim).unwrap_or("");
    if trimmed.is_empty() {
        return Ok(CorsLayer::new()
            .allow_methods(methods)
            .allow_headers(headers));
    }

    if trimmed == "*" {
        return Ok(CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(methods)
            .allow_headers(headers));
    }

    let mut origins = Vec::new();
    for part in trimmed.split(',') {
        let origin = part.trim();
        if origin.is_empty() {
            continue;
        }
        let hv = HeaderValue::from_str(origin)
            .map_err(|e| format!("invalid origin '{origin}' in ALLOWED_ORIGINS: {e}"))?;
        origins.push(hv);
    }

    if origins.is_empty() {
        return Ok(CorsLayer::new()
            .allow_methods(methods)
            .allow_headers(headers));
    }

    Ok(CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods(methods)
        .allow_headers(headers))
}

/// Lightweight per-client sliding-window rate limiter for POST `/api/*` endpoints.
#[derive(Clone)]
pub struct RateLimiter {
    max_requests: usize,
    window: Duration,
    buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self {
            max_requests: max_requests.max(1),
            window,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Check whether `client_key` is permitted at `now`.
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if rate-limited.
    pub fn check_and_record(&self, client_key: &str, now: Instant) -> Result<(), u64> {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if buckets.len() > MAX_RATE_LIMIT_KEYS {
            buckets.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.saturating_duration_since(front) >= self.window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }

        let entry = buckets.entry(client_key.to_string()).or_default();
        while let Some(&front) = entry.front() {
            if now.saturating_duration_since(front) >= self.window {
                entry.pop_front();
            } else {
                break;
            }
        }

        if entry.len() >= self.max_requests {
            let retry_after = entry
                .front()
                .map(|&oldest| {
                    let elapsed = now.saturating_duration_since(oldest);
                    self.window
                        .saturating_sub(elapsed)
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        entry.push_back(now);
        Ok(())
    }
}

fn extract_client_key(req: &Request<Body>) -> String {
    if let Some(cf_ip) = req
        .headers()
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return cf_ip.to_string();
    }

    if let Some(xff) = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        return xff.to_string();
    }

    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip().to_string();
    }

    "unknown".to_string()
}

/// Middleware enforcing sliding-window rate limits on `POST /api/*` routes.
pub async fn rate_limit_middleware(
    axum::extract::State(limiter): axum::extract::State<RateLimiter>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if req.method() == Method::POST && req.uri().path().starts_with("/api/") {
        let key = extract_client_key(&req);
        if let Err(retry_after) = limiter.check_and_record(&key, Instant::now()) {
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({
                    "error": "Too many requests. Please wait a moment and try again."
                })),
            )
                .into_response();
            if let Ok(hv) = HeaderValue::from_str(&retry_after.to_string()) {
                resp.headers_mut().insert(RETRY_AFTER, hv);
            }
            return resp;
        }
    }
    next.run(req).await
}

/// Middleware injecting strict security response headers on every HTTP response.
pub async fn security_headers_middleware(req: Request<Body>, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
    resp
}

/// Construct the full Axum application router with routes, body limit, rate limiting,
/// security headers, and CORS.
pub fn build_app_router(
    state: SharedState,
    cors: CorsLayer,
    rate_limiter: RateLimiter,
) -> Router {
    Router::new()
        .route("/", get(routes::index_page))
        .route("/a", get(routes::attend_page))
        .route("/attend", get(routes::attend_page))
        .route(
            "/static/solana-web3.iife.min.js",
            get(routes::solana_web3_js),
        )
        .route("/api/health", get(routes::health))
        .route("/api/info", get(routes::info))
        .route("/api/esp-poll", get(routes::esp_poll))
        .route("/api/esp-qr", post(routes::esp_report_qr))
        .route("/api/admin/auth", post(routes::admin_auth))
        .route("/api/admin/logout", post(routes::admin_logout))
        .route("/api/admin/qr", get(routes::admin_qr))
        .route("/api/prepare", post(routes::prepare_attendance))
        .route("/api/submit", post(routes::submit_attendance))
        .route("/api/events", get(routes::list_events))
        .route(
            "/api/events/{event_pda}/attendees",
            get(routes::event_attendees),
        )
        .route("/api/events/prepare", post(routes::prepare_event))
        .route("/api/events/create", post(routes::create_event))
        .route("/api/events/activate", post(routes::activate_event))
        .route("/api/events/end/prepare", post(routes::prepare_end_event))
        .route("/api/events/end", post(routes::end_event))
        .route("/api/events/stop", post(routes::stop_event))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            rate_limiter,
            rate_limit_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(cors)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::routes::{ActiveEvent, ActiveEventState, AppState};
    use crate::solana::{derive_event_pda, encode_pubkey, SolanaRpcClient};
    use ed25519_dalek::SigningKey;
    use tokio::sync::RwLock;

    fn make_test_state() -> SharedState {
        let device_sk = SigningKey::from_bytes(&[5u8; 32]);
        let program_id = [11u8; 32];
        let organizer_pubkey = [22u8; 32];
        let event_id = "d3p26".to_string();
        let (event_pda, _) = derive_event_pda(&program_id, &organizer_pubkey, &event_id);

        Arc::new(AppState {
            rpc: SolanaRpcClient::new("http://127.0.0.1:1".to_string()),
            program_id,
            device_pubkey: device_sk.verifying_key().to_bytes(),
            admin_pubkeys: vec![organizer_pubkey],
            cluster: "devnet".to_string(),
            public_base_url: None,
            active_event_path: std::env::temp_dir().join("attend_sol_http_test_active.json"),
            active: RwLock::new(ActiveEventState {
                current: Some(ActiveEvent {
                    event_id,
                    organizer_pubkey,
                    event_pda,
                    count: 1,
                    last_attendee: None,
                    recent: vec![],
                }),
                tx_sigs: HashMap::new(),
                claimed_nonces: HashMap::new(),
                used_admin_sigs: HashMap::new(),
                latest_qr: None,
                admin_sessions: HashMap::new(),
                rotate_seq: 0,
            }),
        })
    }

    #[test]
    fn test_validate_required_pubkey_env_rejects_unset_and_placeholder() {
        assert!(validate_required_pubkey_env("PROGRAM_ID", None).is_err());
        assert!(validate_required_pubkey_env("PROGRAM_ID", Some("")).is_err());
        assert!(validate_required_pubkey_env("PROGRAM_ID", Some("   ")).is_err());
        assert!(
            validate_required_pubkey_env("PROGRAM_ID", Some("11111111111111111111111111111111"))
                .is_err()
        );
        assert!(validate_required_pubkey_env(
            "DEVICE_PUBKEY",
            Some("0000000000000000000000000000000000000000000000000000000000000000")
        )
        .is_err());
        assert!(validate_required_pubkey_env("PROGRAM_ID", Some("not-a-pubkey!")).is_err());

        let valid = encode_pubkey(&[42u8; 32]);
        assert_eq!(
            validate_required_pubkey_env("PROGRAM_ID", Some(&valid)).unwrap(),
            [42u8; 32]
        );
    }

    #[test]
    fn test_build_cors_layer_variants() {
        assert!(build_cors_layer(None).is_ok());
        assert!(build_cors_layer(Some("")).is_ok());
        assert!(build_cors_layer(Some("*")).is_ok());
        assert!(build_cors_layer(Some("https://a.example.com, http://localhost:3000")).is_ok());
        assert!(build_cors_layer(Some("https://bad\norigin")).is_err());
    }

    #[tokio::test]
    async fn test_security_headers_vendor_js_cors_body_limit_and_rate_limit() {
        let state = make_test_state();
        let cors = build_cors_layer(None).unwrap();
        let limiter = RateLimiter::new(3, Duration::from_secs(60));
        let app = build_app_router(state, cors, limiter);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. Health endpoint: security headers + server_time + no wildcard CORS
        let health_resp = client
            .get(format!("{base}/api/health"))
            .header("Origin", "https://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(health_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            health_resp
                .headers()
                .get("x-content-type-options")
                .unwrap(),
            "nosniff"
        );
        assert_eq!(
            health_resp.headers().get("x-frame-options").unwrap(),
            "DENY"
        );
        assert_eq!(
            health_resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        let csp = health_resp
            .headers()
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self' 'unsafe-inline'"));
        assert!(
            health_resp
                .headers()
                .get("access-control-allow-origin")
                .is_none(),
            "same-origin default must not grant wildcard CORS"
        );
        let health_json: serde_json::Value = health_resp.json().await.unwrap();
        assert!(health_json["server_time"].as_i64().unwrap_or(0) > 1_700_000_000);

        // 2. Vendored @solana/web3.js route
        let js_resp = client
            .get(format!("{base}/static/solana-web3.iife.min.js"))
            .send()
            .await
            .unwrap();
        assert_eq!(js_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            js_resp.headers().get("content-type").unwrap(),
            "application/javascript; charset=utf-8"
        );
        assert_eq!(
            js_resp.headers().get("cache-control").unwrap(),
            "public, max-age=31536000, immutable"
        );
        let js_body = js_resp.text().await.unwrap();
        assert!(js_body.contains("solanaWeb3"));
        assert!(js_body.len() > 100_000);

        // 3. Body size limit (>64 KiB rejected with 413 Payload Too Large)
        let big_payload = "x".repeat(MAX_BODY_BYTES + 1024);
        let big_resp = client
            .post(format!("{base}/api/submit"))
            .header("Content-Type", "application/json")
            .header("CF-Connecting-IP", "203.0.113.10")
            .body(format!(r#"{{"signed_tx_b64":"{big_payload}"}}"#))
            .send()
            .await
            .unwrap();
        assert_eq!(big_resp.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

        // 4. Sliding-window rate limiting on POST /api/* (limit = 3 -> 4th gets 429)
        for i in 0..3 {
            let r = client
                .post(format!("{base}/api/submit"))
                .header("CF-Connecting-IP", "203.0.113.20")
                .json(&serde_json::json!({ "signed_tx_b64": "AAAA" }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "request {i} should pass rate limiter and reach handler"
            );
        }
        let limited = client
            .post(format!("{base}/api/submit"))
            .header("CF-Connecting-IP", "203.0.113.20")
            .json(&serde_json::json!({ "signed_tx_b64": "AAAA" }))
            .send()
            .await
            .unwrap();
        assert_eq!(limited.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().get("retry-after").is_some());

        // GET routes are not blocked by POST rate limit
        let still_ok = client
            .get(format!("{base}/api/health"))
            .header("CF-Connecting-IP", "203.0.113.20")
            .send()
            .await
            .unwrap();
        assert_eq!(still_ok.status(), reqwest::StatusCode::OK);

        server_handle.abort();
    }
}
