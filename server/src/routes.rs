use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use axum::Json;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use qrcodegen::{QrCode, QrCodeEcc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

use crate::solana::{
    build_attendance_message, build_unsigned_attendance_tx, build_unsigned_initialize_event_tx,
    build_unsigned_set_event_active_tx, decode_pubkey, decode_signature, decode_signature_b64,
    derive_attendance_pda, derive_event_pda, encode_pubkey, short_pubkey, validate_attendance_tx,
    validate_initialize_event_tx, validate_set_event_active_tx, verify_device_signature,
    verify_ed25519_signature, OnChainAttendance, SolanaRpcClient, MAX_FUTURE_SKEW_SECS,
    MAX_QR_AGE_SECS, MAX_QR_CLAIM_AGE_SECS,
};

const INDEX_HTML: &str = include_str!("../static/index.html");
const ATTEND_HTML: &str = include_str!("../static/attend.html");
const SOLANA_WEB3_JS: &str = include_str!("../static/vendor/solana-web3.iife.min.js");

/// Allowed timestamp window (seconds) for signed organizer activation/stop challenges.
pub const MAX_ACTIVATE_SKEW_SECS: i64 = 60;

/// Retention duration (seconds) for tracked QR nonces (Claimed / Submitting / Burned):
/// `MAX_QR_AGE_SECS + MAX_FUTURE_SKEW_SECS + 60` = 110s, well past on-chain expiry.
pub const NONCE_RETENTION_SECS: i64 = MAX_QR_AGE_SECS + MAX_FUTURE_SKEW_SECS + 60;

/// Hard cap on in-memory tracked nonces to prevent unbounded memory growth / DoS.
pub const MAX_TRACKED_NONCES: usize = 10_000;

/// Retention duration (seconds) for used admin activation/stop signatures:
/// `2 * MAX_ACTIVATE_SKEW_SECS + 10` = 130s.
pub const ADMIN_SIG_RETENTION_SECS: i64 = 2 * MAX_ACTIVATE_SKEW_SECS + 10;

/// Hard cap on in-memory tracked admin signatures.
pub const MAX_TRACKED_ADMIN_SIGS: usize = 10_000;

/// Admin QR session token TTL (1 hour).
pub const ADMIN_SESSION_TTL_SECS: i64 = 3_600;

/// Hard cap on concurrent in-memory admin sessions.
pub const MAX_ADMIN_SESSIONS: usize = 256;

/// Expected hardware QR rotation interval (seconds), matching firmware `QR_ROTATE_SECS`.
pub const QR_ROTATE_INTERVAL_SECS: i64 = 12;

#[derive(Clone, Debug, Serialize)]
pub struct AttendeeEntry {
    pub attendee: String,
    pub attendee_short: String,
    pub attendance_pda: String,
    pub checked_in_at: i64,
    pub nonce: u64,
    pub tx_signature: Option<String>,
    pub explorer_url: String,
    pub proof_type: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedActiveEvent {
    #[serde(default)]
    pub standby: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_pda: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organizer_pubkey: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadedActiveEvent {
    Standby,
    Active {
        organizer_pubkey: [u8; 32],
        event_pda: [u8; 32],
        event_id: String,
    },
}

#[derive(Clone, Debug)]
pub struct ActiveEvent {
    pub event_id: String,
    pub organizer_pubkey: [u8; 32],
    pub event_pda: [u8; 32],
    pub count: u64,
    pub last_attendee: Option<String>,
    pub recent: Vec<AttendeeEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonceStatus {
    Claimed,
    Submitting,
    Burned,
}

#[derive(Clone, Debug)]
pub struct ClaimedNonce {
    pub attendee: String,
    pub qr_timestamp: i64,
    pub claimed_at: i64,
    pub status: NonceStatus,
}

#[derive(Clone, Debug)]
pub struct LatestDeviceQr {
    pub event_id: String,
    pub timestamp: i64,
    pub nonce: u64,
    pub signature_b64url: String,
    pub reported_at: i64,
}

#[derive(Clone, Debug)]
pub struct AdminSession {
    pub pubkey: [u8; 32],
    pub expires_at: i64,
}

#[derive(Default)]
pub struct ActiveEventState {
    pub current: Option<ActiveEvent>,
    pub tx_sigs: HashMap<String, String>,
    pub claimed_nonces: HashMap<(String, u64), ClaimedNonce>,
    pub used_admin_sigs: HashMap<[u8; 64], i64>,
    pub latest_qr: Option<LatestDeviceQr>,
    pub admin_sessions: HashMap<String, AdminSession>,
    pub rotate_seq: u64,
}

pub struct AppState {
    pub rpc: SolanaRpcClient,
    pub program_id: [u8; 32],
    pub device_pubkey: [u8; 32],
    pub admin_pubkeys: Vec<[u8; 32]>,
    pub cluster: String,
    pub public_base_url: Option<String>,
    pub active_event_path: PathBuf,
    pub active: RwLock<ActiveEventState>,
}

impl AppState {
    pub fn is_admin(&self, pubkey: &[u8; 32]) -> bool {
        self.admin_pubkeys.contains(pubkey)
    }
}

pub type SharedState = Arc<AppState>;

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before UNIX_EPOCH")
        .as_secs() as i64
}

pub fn explorer_tx_url(sig: &str, cluster: &str) -> String {
    if cluster == "mainnet-beta" {
        format!("https://explorer.solana.com/tx/{sig}")
    } else {
        format!("https://explorer.solana.com/tx/{sig}?cluster={cluster}")
    }
}

pub fn explorer_address_url(address: &str, cluster: &str) -> String {
    if cluster == "mainnet-beta" {
        format!("https://explorer.solana.com/address/{address}")
    } else {
        format!("https://explorer.solana.com/address/{address}?cluster={cluster}")
    }
}

/// Parse comma-separated `ADMIN_PUBKEYS` (base58 or hex) and always include `organizer_pubkey`.
pub fn parse_admin_pubkeys(raw: &str, organizer_pubkey: [u8; 32]) -> Result<Vec<[u8; 32]>, String> {
    let mut keys = vec![organizer_pubkey];
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pk = decode_pubkey(trimmed)?;
        if !keys.contains(&pk) {
            keys.push(pk);
        }
    }
    Ok(keys)
}

/// Validate new `event_id`: 1..=16 chars matching `[A-Za-z0-9_-]`.
pub fn validate_event_id(event_id: &str) -> Result<(), String> {
    if event_id.is_empty() || event_id.len() > 16 {
        return Err("event_id must be 1..=16 characters long".to_string());
    }
    if !event_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(
            "event_id may only contain ASCII letters, digits, '_' and '-' ([A-Za-z0-9_-])"
                .to_string(),
        );
    }
    Ok(())
}

/// Determine path for `.active_event.json` whether started from `server/` or repo root.
pub fn resolve_active_event_path() -> PathBuf {
    if let Ok(custom) = std::env::var("ACTIVE_EVENT_FILE") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if Path::new("server").is_dir() && Path::new("server/Cargo.toml").is_file() {
        PathBuf::from("server/.active_event.json")
    } else {
        PathBuf::from(".active_event.json")
    }
}

/// Load persisted active event (or Standby mode) from JSON if valid and matching `program_id`.
pub fn load_persisted_active_event(
    path: &Path,
    program_id: &[u8; 32],
) -> Option<LoadedActiveEvent> {
    let raw = std::fs::read_to_string(path).ok()?;
    let persisted: PersistedActiveEvent = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "Failed to parse persisted active event JSON; falling back to .env");
            return None;
        }
    };

    if persisted.standby {
        return Some(LoadedActiveEvent::Standby);
    }

    let event_id = persisted.event_id?;
    let organizer_pubkey_str = persisted.organizer_pubkey?;
    let event_pda_str = persisted.event_pda?;

    if event_id.is_empty() || event_id.len() > 32 {
        tracing::warn!(path = %path.display(), "Persisted active event has invalid event_id; falling back to .env");
        return None;
    }
    let organizer_pubkey = decode_pubkey(&organizer_pubkey_str).ok()?;
    let event_pda = decode_pubkey(&event_pda_str).ok()?;
    let (derived_pda, _) = derive_event_pda(program_id, &organizer_pubkey, &event_id);
    if derived_pda != event_pda {
        tracing::warn!(
            path = %path.display(),
            "Persisted event_pda does not match derived PDA for current PROGRAM_ID; falling back to .env"
        );
        return None;
    }

    Some(LoadedActiveEvent::Active {
        organizer_pubkey,
        event_pda,
        event_id,
    })
}

/// Persist active `{ standby: false, event_pda, event_id, organizer_pubkey }` to disk.
pub fn save_persisted_active_event(
    path: &Path,
    event_pda: &[u8; 32],
    event_id: &str,
    organizer_pubkey: &[u8; 32],
) -> Result<(), String> {
    let payload = PersistedActiveEvent {
        standby: false,
        event_pda: Some(encode_pubkey(event_pda)),
        event_id: Some(event_id.to_string()),
        organizer_pubkey: Some(encode_pubkey(organizer_pubkey)),
    };
    let json = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize active event: {e}"))?;
    std::fs::write(path, json)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

/// Persist Standby mode (`{"standby": true}`) to disk.
pub fn save_persisted_standby(path: &Path) -> Result<(), String> {
    let payload = PersistedActiveEvent {
        standby: true,
        event_pda: None,
        event_id: None,
        organizer_pubkey: None,
    };
    let json = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("failed to serialize standby state: {e}"))?;
    std::fs::write(path, json)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))
}

/// Convert on-chain `AttendanceRecord`s into API `AttendeeEntry` items, enriching with session `tx_sigs`.
pub fn attendee_entries_from_chain(
    records: &[OnChainAttendance],
    tx_sigs: &HashMap<String, String>,
    cluster: &str,
) -> Vec<AttendeeEntry> {
    records
        .iter()
        .map(|rec| {
            let attendee_b58 = encode_pubkey(&rec.attendee);
            let pda_b58 = encode_pubkey(&rec.attendance_pda);
            let tx_sig = tx_sigs.get(&pda_b58).cloned();
            let (explorer_url, proof_type) = match &tx_sig {
                Some(sig) => (explorer_tx_url(sig, cluster), "tx".to_string()),
                None => (explorer_address_url(&pda_b58, cluster), "pda".to_string()),
            };
            AttendeeEntry {
                attendee_short: short_pubkey(&attendee_b58),
                attendee: attendee_b58,
                attendance_pda: pda_b58,
                checked_in_at: rec.checked_in_at,
                nonce: rec.nonce,
                tx_signature: tx_sig,
                explorer_url,
                proof_type,
            }
        })
        .collect()
}

/// Merge on-chain records with in-memory session entries (preserving freshly submitted tx signatures).
fn merge_attendees(
    chain_records: Option<Vec<OnChainAttendance>>,
    session_recent: &[AttendeeEntry],
    tx_sigs: &HashMap<String, String>,
    cluster: &str,
) -> Vec<AttendeeEntry> {
    let Some(records) = chain_records else {
        return session_recent.to_vec();
    };

    let mut by_pda: HashMap<String, AttendeeEntry> = HashMap::new();
    for entry in attendee_entries_from_chain(&records, tx_sigs, cluster) {
        by_pda.insert(entry.attendance_pda.clone(), entry);
    }

    for entry in session_recent {
        match by_pda.get_mut(&entry.attendance_pda) {
            Some(existing) => {
                if existing.tx_signature.is_none() {
                    if let Some(sig) = &entry.tx_signature {
                        existing.tx_signature = Some(sig.clone());
                        existing.explorer_url = explorer_tx_url(sig, cluster);
                        existing.proof_type = "tx".to_string();
                    }
                }
            }
            None => {
                by_pda.insert(entry.attendance_pda.clone(), entry.clone());
            }
        }
    }

    let mut merged: Vec<AttendeeEntry> = by_pda.into_values().collect();
    merged.sort_by(|a, b| {
        b.checked_in_at
            .cmp(&a.checked_in_at)
            .then_with(|| b.nonce.cmp(&a.nonce))
    });
    merged
}

fn api_err(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({ "error": msg.into() })))
}

pub async fn index_page() -> Html<&'static str> {
    Html(INDEX_HTML)
}

pub async fn attend_page() -> Html<&'static str> {
    Html(ATTEND_HTML)
}

pub async fn solana_web3_js() -> impl IntoResponse {
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (
                axum::http::header::CACHE_CONTROL,
                "public, max-age=31536000, immutable",
            ),
        ],
        SOLANA_WEB3_JS,
    )
}

pub async fn health(State(state): State<SharedState>) -> impl IntoResponse {
    let active = state.active.read().await;
    let (is_active, event_id, event_pda) = match &active.current {
        Some(ev) => (
            true,
            Some(ev.event_id.clone()),
            Some(encode_pubkey(&ev.event_pda)),
        ),
        None => (false, None, None),
    };
    Json(serde_json::json!({
        "status": "ok",
        "active": is_active,
        "event_id": event_id,
        "event_pda": event_pda,
        "program_id": encode_pubkey(&state.program_id),
        "cluster": state.cluster,
        "server_time": now_unix()
    }))
}

pub async fn info(State(state): State<SharedState>) -> impl IntoResponse {
    let admin_pubkeys: Vec<String> = state.admin_pubkeys.iter().map(encode_pubkey).collect();

    let snapshot = {
        let active = state.active.read().await;
        active
            .current
            .as_ref()
            .map(|ev| (ev.clone(), active.tx_sigs.clone()))
    };

    let Some((ev, tx_sigs)) = snapshot else {
        return Json(serde_json::json!({
            "active": false,
            "event_id": serde_json::Value::Null,
            "program_id": encode_pubkey(&state.program_id),
            "organizer_pubkey": serde_json::Value::Null,
            "event_pda": serde_json::Value::Null,
            "device_pubkey": encode_pubkey(&state.device_pubkey),
            "cluster": state.cluster,
            "count": 0u64,
            "last_attendee": serde_json::Value::Null,
            "attendees": Vec::<AttendeeEntry>::new(),
            "admin_pubkeys": admin_pubkeys
        }));
    };

    // Uses 15s TTL cache; falls back gracefully to in-memory session state on RPC errors.
    let chain_records = state
        .rpc
        .fetch_event_attendees(&state.program_id, &ev.event_pda)
        .await
        .ok();
    let attendees = merge_attendees(chain_records, &ev.recent, &tx_sigs, &state.cluster);
    let count = ev.count.max(attendees.len() as u64);
    let effective_last = ev
        .last_attendee
        .or_else(|| attendees.first().map(|a| a.attendee_short.clone()));

    Json(serde_json::json!({
        "active": true,
        "event_id": ev.event_id,
        "program_id": encode_pubkey(&state.program_id),
        "organizer_pubkey": encode_pubkey(&ev.organizer_pubkey),
        "event_pda": encode_pubkey(&ev.event_pda),
        "device_pubkey": encode_pubkey(&state.device_pubkey),
        "cluster": state.cluster,
        "count": count,
        "last_attendee": effective_last,
        "attendees": attendees,
        "admin_pubkeys": admin_pubkeys
    }))
}

#[derive(Serialize)]
pub struct EspPollResponse {
    pub active: bool,
    pub event_id: String,
    pub count: u64,
    pub last: String,
    pub rotate_seq: u64,
}

/// Lightweight JSON polled by the ESP32-S3 every 3 seconds.
pub async fn esp_poll(State(state): State<SharedState>) -> Json<EspPollResponse> {
    let active = state.active.read().await;
    match &active.current {
        Some(ev) => Json(EspPollResponse {
            active: true,
            event_id: ev.event_id.clone(),
            count: ev.count,
            last: ev.last_attendee.clone().unwrap_or_default(),
            rotate_seq: active.rotate_seq,
        }),
        None => Json(EspPollResponse {
            active: false,
            event_id: String::new(),
            count: 0,
            last: String::new(),
            rotate_seq: active.rotate_seq,
        }),
    }
}

fn deserialize_u64_from_string_or_int<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct U64OrStringVisitor;

    impl<'de> serde::de::Visitor<'de> for U64OrStringVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a u64 integer or a base-10 string representing a u64")
        }

        fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<u64, E> {
            Ok(value)
        }

        fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<u64, E> {
            u64::try_from(value).map_err(|_| E::custom(format!("negative u64 value: {value}")))
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<u64, E> {
            value
                .trim()
                .parse::<u64>()
                .map_err(|_| E::custom(format!("invalid u64 string: '{value}'")))
        }
    }

    deserializer.deserialize_any(U64OrStringVisitor)
}

#[derive(Deserialize)]
pub struct PrepareRequest {
    pub e: String,
    pub t: i64,
    #[serde(deserialize_with = "deserialize_u64_from_string_or_int")]
    pub n: u64,
    pub s: String,
    pub attendee: String,
}

#[derive(Serialize)]
pub struct PrepareResponse {
    pub transaction_b64: String,
    pub event_pda: String,
    pub attendance_pda: String,
    pub message: String,
    pub expires_in_secs: i64,
}

fn prune_claimed_nonces(claimed_nonces: &mut HashMap<(String, u64), ClaimedNonce>, now: i64) {
    claimed_nonces.retain(|_, v| now - v.qr_timestamp <= NONCE_RETENTION_SECS);
}

async fn record_or_reject_admin_sig(
    state: &SharedState,
    sig_bytes: [u8; 64],
    now: i64,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let mut active = state.active.write().await;
    active
        .used_admin_sigs
        .retain(|_, ts| now - *ts <= ADMIN_SIG_RETENTION_SECS);
    if active.used_admin_sigs.contains_key(&sig_bytes) {
        return Err(api_err(
            StatusCode::CONFLICT,
            "This signed admin challenge has already been used. Please sign a fresh request.",
        ));
    }
    if active.used_admin_sigs.len() >= MAX_TRACKED_ADMIN_SIGS {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Server busy: admin signature replay table is full. Please retry shortly.",
        ));
    }
    active.used_admin_sigs.insert(sig_bytes, now);
    Ok(())
}

/// Verify the ESP32-S3 hardware Ed25519 signature and return an unsigned Solana transaction
/// containing `[Ed25519SigVerify, attend_sol::record_attendance]`.
pub async fn prepare_attendance(
    State(state): State<SharedState>,
    Json(req): Json<PrepareRequest>,
) -> Result<Json<PrepareResponse>, (StatusCode, Json<serde_json::Value>)> {
    let (active_event_id, active_event_pda) = {
        let active = state.active.read().await;
        match &active.current {
            Some(ev) => (ev.event_id.clone(), ev.event_pda),
            None => {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "No active event right now",
                ));
            }
        }
    };

    if req.e != active_event_id {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "Event mismatch: QR is for '{}', active event is '{}'",
                req.e, active_event_id
            ),
        ));
    }

    let now = now_unix();
    let age = now - req.t;
    if age < -MAX_FUTURE_SKEW_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "QR timestamp is in the future (check ESP32 SNTP clock)",
        ));
    }
    if age > MAX_QR_CLAIM_AGE_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "QR scan window expired ({age}s old, max {MAX_QR_CLAIM_AGE_SECS}s). Please scan the refreshed QR on the ESP32-S3 display."
            ),
        ));
    }

    let attendee_bytes = decode_pubkey(&req.attendee)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid attendee wallet: {e}")))?;
    let sig_bytes = decode_signature(&req.s)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid QR signature: {e}")))?;

    let message = build_attendance_message(&req.e, req.t, req.n);
    verify_device_signature(&state.device_pubkey, message.as_bytes(), &sig_bytes)
        .map_err(|e| api_err(StatusCode::UNAUTHORIZED, e))?;

    let attendee_b58 = encode_pubkey(&attendee_bytes);
    let event_pda_b58 = encode_pubkey(&active_event_pda);
    let nonce_key = (event_pda_b58.clone(), req.n);
    {
        let mut active = state.active.write().await;
        prune_claimed_nonces(&mut active.claimed_nonces, now);
        if let Some(entry) = active.claimed_nonces.get(&nonce_key) {
            match entry.status {
                NonceStatus::Burned => {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        "This single-use QR code has already been used. Please scan a fresh QR on the ESP32-S3 display.",
                    ));
                }
                NonceStatus::Submitting => {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        "This single-use QR code is currently being submitted. Please wait or scan a fresh QR on the ESP32-S3 display.",
                    ));
                }
                NonceStatus::Claimed => {
                    if entry.attendee != attendee_b58 {
                        return Err(api_err(
                            StatusCode::CONFLICT,
                            "This single-use QR code was already claimed by another attendee. Please scan a fresh QR on the ESP32-S3 display.",
                        ));
                    }
                    if entry.qr_timestamp != req.t {
                        return Err(api_err(
                            StatusCode::CONFLICT,
                            "This single-use QR nonce was already claimed with a different timestamp.",
                        ));
                    }
                }
            }
        } else {
            if active.claimed_nonces.len() >= MAX_TRACKED_NONCES {
                return Err(api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Server busy: active nonce capacity reached. Please retry shortly.",
                ));
            }
            active.claimed_nonces.insert(
                nonce_key,
                ClaimedNonce {
                    attendee: attendee_b58,
                    qr_timestamp: req.t,
                    claimed_at: now,
                    status: NonceStatus::Claimed,
                },
            );
        }
    }

    let (attendance_pda, _) =
        derive_attendance_pda(&state.program_id, &active_event_pda, &attendee_bytes);

    let blockhash = state
        .rpc
        .get_latest_blockhash()
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Devnet RPC error: {e}")))?;

    let unsigned_tx = build_unsigned_attendance_tx(
        &state.program_id,
        &active_event_pda,
        &attendance_pda,
        &attendee_bytes,
        &state.device_pubkey,
        &sig_bytes,
        message.as_bytes(),
        req.t,
        req.n,
        &blockhash,
    )
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(PrepareResponse {
        transaction_b64: B64_STD.encode(unsigned_tx),
        event_pda: event_pda_b58,
        attendance_pda: encode_pubkey(&attendance_pda),
        message,
        expires_in_secs: (MAX_QR_CLAIM_AGE_SECS - age).max(0),
    }))
}

#[derive(Deserialize)]
pub struct SubmitRequest {
    pub signed_tx_b64: String,
}

#[derive(Serialize)]
pub struct SubmitResponse {
    pub ok: bool,
    pub tx_signature: String,
    pub explorer_url: String,
    pub attendee: String,
    pub count: u64,
}

/// Validate, broadcast, and confirm a wallet-signed `record_attendance` transaction on Solana Devnet.
pub async fn submit_attendance(
    State(state): State<SharedState>,
    Json(req): Json<SubmitRequest>,
) -> Result<Json<SubmitResponse>, (StatusCode, Json<serde_json::Value>)> {
    let (active_event_id, active_event_pda) = {
        let active = state.active.read().await;
        match &active.current {
            Some(ev) => (ev.event_id.clone(), ev.event_pda),
            None => {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "No active event right now",
                ));
            }
        }
    };

    let validated = validate_attendance_tx(
        &req.signed_tx_b64,
        &state.program_id,
        &active_event_pda,
        &active_event_id,
        &state.device_pubkey,
    )
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    let attendee_b58 = encode_pubkey(&validated.attendee);
    let attendance_pda_b58 = encode_pubkey(&validated.attendance_pda);
    let event_pda_b58 = encode_pubkey(&active_event_pda);
    let nonce_key = (event_pda_b58.clone(), validated.nonce);

    // Atomically validate prior /api/prepare claim and transition Claimed -> Submitting under write lock.
    {
        let now = now_unix();
        let mut active = state.active.write().await;
        prune_claimed_nonces(&mut active.claimed_nonces, now);
        let Some(entry) = active.claimed_nonces.get_mut(&nonce_key) else {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "This QR nonce has not been claimed via /api/prepare or has expired. Please scan a fresh QR on the ESP32-S3 display.",
            ));
        };
        match entry.status {
            NonceStatus::Burned => {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "This single-use QR nonce has already been used.",
                ));
            }
            NonceStatus::Submitting => {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "This single-use QR nonce is already being submitted.",
                ));
            }
            NonceStatus::Claimed => {
                if entry.attendee != attendee_b58 {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        "This single-use QR nonce is claimed by another wallet.",
                    ));
                }
                if entry.qr_timestamp != validated.timestamp {
                    return Err(api_err(
                        StatusCode::CONFLICT,
                        "Transaction QR timestamp does not match the claimed nonce.",
                    ));
                }
                entry.status = NonceStatus::Submitting;
            }
        }
    }

    let tx_sig = match state.rpc.send_signed_transaction(&req.signed_tx_b64).await {
        Ok(sig) => sig,
        Err(e) => {
            // Roll back Submitting -> Claimed if broadcast failed before landing on-chain.
            let mut active = state.active.write().await;
            if let Some(entry) = active.claimed_nonces.get_mut(&nonce_key) {
                if entry.status == NonceStatus::Submitting
                    && entry.attendee == attendee_b58
                    && entry.qr_timestamp == validated.timestamp
                {
                    entry.status = NonceStatus::Claimed;
                }
            }
            return Err(api_err(StatusCode::BAD_REQUEST, e));
        }
    };

    state
        .rpc
        .confirm_transaction(&tx_sig)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e))?;

    state.rpc.invalidate_events_cache().await;
    state
        .rpc
        .invalidate_attendees_cache(&active_event_pda)
        .await;

    let chain_count = state
        .rpc
        .fetch_event_attendee_count(&event_pda_b58)
        .await
        .ok()
        .flatten();

    let explorer = explorer_tx_url(&tx_sig, &state.cluster);
    let short = short_pubkey(&attendee_b58);

    let count = {
        let now = now_unix();
        let mut active = state.active.write().await;
        prune_claimed_nonces(&mut active.claimed_nonces, now);
        let claimed_at = active
            .claimed_nonces
            .get(&nonce_key)
            .map(|e| e.claimed_at)
            .unwrap_or(now);
        active.claimed_nonces.insert(
            nonce_key,
            ClaimedNonce {
                attendee: attendee_b58.clone(),
                qr_timestamp: validated.timestamp,
                claimed_at,
                status: NonceStatus::Burned,
            },
        );
        active.rotate_seq = active.rotate_seq.wrapping_add(1);
        if active
            .latest_qr
            .as_ref()
            .is_some_and(|qr| qr.event_id == active_event_id && qr.nonce == validated.nonce)
        {
            active.latest_qr = None;
        }
        active
            .tx_sigs
            .insert(attendance_pda_b58.clone(), tx_sig.clone());

        if let Some(cur) = active.current.as_mut() {
            if cur.event_pda == active_event_pda {
                cur.count = chain_count.unwrap_or(cur.count + 1);
                cur.last_attendee = Some(short.clone());
                cur.recent.retain(|e| e.attendance_pda != attendance_pda_b58);
                cur.recent.insert(
                    0,
                    AttendeeEntry {
                        attendee: attendee_b58.clone(),
                        attendee_short: short,
                        attendance_pda: attendance_pda_b58,
                        checked_in_at: now,
                        nonce: validated.nonce,
                        tx_signature: Some(tx_sig.clone()),
                        explorer_url: explorer.clone(),
                        proof_type: "tx".to_string(),
                    },
                );
                if cur.recent.len() > 200 {
                    cur.recent.truncate(200);
                }
                cur.count
            } else {
                chain_count.unwrap_or(1)
            }
        } else {
            chain_count.unwrap_or(1)
        }
    };

    tracing::info!(
        attendee = %attendee_b58,
        tx = %tx_sig,
        count = count,
        "Attendance confirmed on Solana"
    );

    Ok(Json(SubmitResponse {
        ok: true,
        tx_signature: tx_sig,
        explorer_url: explorer,
        attendee: attendee_b58,
        count,
    }))
}

#[derive(Serialize)]
pub struct EventSummary {
    pub event_pda: String,
    pub event_id: String,
    pub organizer: String,
    pub attendee_count: u64,
    pub is_active: bool,
    pub is_current: bool,
    pub explorer_url: String,
}

#[derive(Serialize)]
pub struct EventsListResponse {
    pub active_event_pda: Option<String>,
    pub events: Vec<EventSummary>,
}

/// `GET /api/events` — list all on-chain events bound to this device (15s cached).
pub async fn list_events(
    State(state): State<SharedState>,
) -> Result<Json<EventsListResponse>, (StatusCode, Json<serde_json::Value>)> {
    let active_event_pda = state
        .active
        .read()
        .await
        .current
        .as_ref()
        .map(|ev| ev.event_pda);
    let active_event_pda_b58 = active_event_pda.as_ref().map(encode_pubkey);

    let on_chain = state
        .rpc
        .fetch_events_for_device(&state.program_id, &state.device_pubkey)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Devnet RPC error: {e}")))?;

    let mut events: Vec<EventSummary> = on_chain
        .into_iter()
        .map(|ev| {
            let pda_b58 = encode_pubkey(&ev.event_pda);
            let is_current = active_event_pda == Some(ev.event_pda);
            EventSummary {
                explorer_url: explorer_address_url(&pda_b58, &state.cluster),
                event_pda: pda_b58,
                event_id: ev.event_id,
                organizer: encode_pubkey(&ev.organizer),
                attendee_count: ev.attendee_count,
                is_active: ev.is_active,
                is_current,
            }
        })
        .collect();

    events.sort_by(|a, b| {
        b.is_current
            .cmp(&a.is_current)
            .then_with(|| b.is_active.cmp(&a.is_active))
            .then_with(|| b.attendee_count.cmp(&a.attendee_count))
            .then_with(|| a.event_id.cmp(&b.event_id))
    });

    Ok(Json(EventsListResponse {
        active_event_pda: active_event_pda_b58,
        events,
    }))
}

#[derive(Serialize)]
pub struct EventAttendeesResponse {
    pub event_pda: String,
    pub attendees: Vec<AttendeeEntry>,
}

/// `GET /api/events/{event_pda}/attendees` — list all on-chain attendees for any event (15s cached).
pub async fn event_attendees(
    State(state): State<SharedState>,
    AxumPath(event_pda_str): AxumPath<String>,
) -> Result<Json<EventAttendeesResponse>, (StatusCode, Json<serde_json::Value>)> {
    let event_pda = decode_pubkey(&event_pda_str)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid event_pda: {e}")))?;
    let event_pda_b58 = encode_pubkey(&event_pda);

    let records = state
        .rpc
        .fetch_event_attendees(&state.program_id, &event_pda)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Devnet RPC error: {e}")))?;

    let (tx_sigs, session_recent) = {
        let active = state.active.read().await;
        let recent = active
            .current
            .as_ref()
            .filter(|cur| cur.event_pda == event_pda)
            .map(|cur| cur.recent.clone())
            .unwrap_or_default();
        (active.tx_sigs.clone(), recent)
    };

    let attendees = merge_attendees(Some(records), &session_recent, &tx_sigs, &state.cluster);

    Ok(Json(EventAttendeesResponse {
        event_pda: event_pda_b58,
        attendees,
    }))
}

#[derive(Deserialize)]
pub struct PrepareEventRequest {
    pub event_id: String,
    pub organizer: String,
}

#[derive(Serialize)]
pub struct PrepareEventResponse {
    pub transaction_b64: String,
    pub event_pda: String,
    pub event_id: String,
}

/// `POST /api/events/prepare` — build an unsigned `initialize_event` transaction for an authorized admin.
pub async fn prepare_event(
    State(state): State<SharedState>,
    Json(req): Json<PrepareEventRequest>,
) -> Result<Json<PrepareEventResponse>, (StatusCode, Json<serde_json::Value>)> {
    let organizer = decode_pubkey(&req.organizer)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid organizer pubkey: {e}")))?;

    if !state.is_admin(&organizer) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Connected wallet is not authorized to manage events (not in ADMIN_PUBKEYS)",
        ));
    }

    validate_event_id(&req.event_id).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    let existing = state
        .rpc
        .fetch_events_for_device(&state.program_id, &state.device_pubkey)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Devnet RPC error: {e}")))?;

    if existing.iter().any(|ev| ev.event_id == req.event_id) {
        return Err(api_err(
            StatusCode::CONFLICT,
            format!(
                "An event with event_id '{}' already exists for this device",
                req.event_id
            ),
        ));
    }

    let (event_pda, _) = derive_event_pda(&state.program_id, &organizer, &req.event_id);
    let blockhash = state
        .rpc
        .get_latest_blockhash()
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Devnet RPC error: {e}")))?;

    let unsigned_tx = build_unsigned_initialize_event_tx(
        &state.program_id,
        &organizer,
        &req.event_id,
        &state.device_pubkey,
        &blockhash,
    )
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(PrepareEventResponse {
        transaction_b64: B64_STD.encode(unsigned_tx),
        event_pda: encode_pubkey(&event_pda),
        event_id: req.event_id,
    }))
}

#[derive(Deserialize)]
pub struct CreateEventRequest {
    pub signed_tx_b64: String,
    pub event_id: String,
    pub organizer: String,
}

#[derive(Serialize)]
pub struct CreateEventResponse {
    pub ok: bool,
    pub tx_signature: String,
    pub explorer_url: String,
    pub event_pda: String,
    pub event_id: String,
}

/// `POST /api/events/create` — validate, broadcast, confirm `initialize_event` tx, and activate the new event.
pub async fn create_event(
    State(state): State<SharedState>,
    Json(req): Json<CreateEventRequest>,
) -> Result<Json<CreateEventResponse>, (StatusCode, Json<serde_json::Value>)> {
    let organizer = decode_pubkey(&req.organizer)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid organizer pubkey: {e}")))?;

    if !state.is_admin(&organizer) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Connected wallet is not authorized to create events (not in ADMIN_PUBKEYS)",
        ));
    }

    validate_event_id(&req.event_id).map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    let (event_pda, _) = derive_event_pda(&state.program_id, &organizer, &req.event_id);

    validate_initialize_event_tx(
        &req.signed_tx_b64,
        &state.program_id,
        &event_pda,
        &organizer,
        &req.event_id,
        &state.device_pubkey,
    )
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    let tx_sig = state
        .rpc
        .send_signed_transaction(&req.signed_tx_b64)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    state
        .rpc
        .confirm_transaction(&tx_sig)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e))?;

    {
        let mut active = state.active.write().await;
        active.current = Some(ActiveEvent {
            event_id: req.event_id.clone(),
            organizer_pubkey: organizer,
            event_pda,
            count: 0,
            last_attendee: None,
            recent: Vec::new(),
        });
        active.latest_qr = None;
        active.rotate_seq = active.rotate_seq.wrapping_add(1);
    }

    if let Err(e) = save_persisted_active_event(
        &state.active_event_path,
        &event_pda,
        &req.event_id,
        &organizer,
    ) {
        tracing::warn!(error = %e, "Could not persist active event file");
    }

    state.rpc.invalidate_events_cache().await;

    let explorer = explorer_tx_url(&tx_sig, &state.cluster);
    let event_pda_b58 = encode_pubkey(&event_pda);

    tracing::info!(
        event_id = %req.event_id,
        event_pda = %event_pda_b58,
        organizer = %encode_pubkey(&organizer),
        tx = %tx_sig,
        "Created and activated new event on Solana"
    );

    Ok(Json(CreateEventResponse {
        ok: true,
        tx_signature: tx_sig,
        explorer_url: explorer,
        event_pda: event_pda_b58,
        event_id: req.event_id,
    }))
}

#[derive(Deserialize)]
pub struct ActivateEventRequest {
    pub event_pda: String,
    pub organizer: String,
    pub timestamp: i64,
    pub signature_b64: String,
}

#[derive(Serialize)]
pub struct ActivateEventResponse {
    pub ok: bool,
    pub event_pda: String,
    pub event_id: String,
    pub count: u64,
}

/// `POST /api/events/activate` — switch active event after verifying admin wallet Ed25519 signature.
pub async fn activate_event(
    State(state): State<SharedState>,
    Json(req): Json<ActivateEventRequest>,
) -> Result<Json<ActivateEventResponse>, (StatusCode, Json<serde_json::Value>)> {
    let organizer = decode_pubkey(&req.organizer)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid organizer pubkey: {e}")))?;

    if !state.is_admin(&organizer) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Connected wallet is not authorized to activate events (not in ADMIN_PUBKEYS)",
        ));
    }

    let event_pda = decode_pubkey(&req.event_pda)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid event_pda: {e}")))?;
    let event_pda_b58 = encode_pubkey(&event_pda);

    let now = now_unix();
    if (now - req.timestamp).abs() > MAX_ACTIVATE_SKEW_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "Activation timestamp expired or too far in the future (allowed +/-{MAX_ACTIVATE_SKEW_SECS}s)"
            ),
        ));
    }

    let sig_bytes = decode_signature_b64(&req.signature_b64)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid signature_b64: {e}")))?;

    let challenge = format!("attend-sol:activate:{event_pda_b58}:{}", req.timestamp);
    verify_ed25519_signature(&organizer, challenge.as_bytes(), &sig_bytes)
        .map_err(|_| api_err(StatusCode::UNAUTHORIZED, "Invalid organizer wallet signature"))?;

    record_or_reject_admin_sig(&state, sig_bytes, now).await?;

    let on_chain_event = state
        .rpc
        .fetch_event_account(&state.program_id, &event_pda)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Devnet RPC error: {e}")))?
        .ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                format!("EventAccount '{event_pda_b58}' not found on-chain"),
            )
        })?;

    if on_chain_event.device_pubkey != state.device_pubkey {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "EventAccount does not belong to this AttendSol device",
        ));
    }

    if !on_chain_event.is_active {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "This event is closed on-chain and cannot be reactivated without reopening",
        ));
    }

    state.rpc.invalidate_events_cache().await;
    state.rpc.invalidate_attendees_cache(&event_pda).await;

    let chain_attendees = state
        .rpc
        .fetch_event_attendees(&state.program_id, &event_pda)
        .await
        .unwrap_or_default();

    let count = {
        let mut active = state.active.write().await;
        let entries = attendee_entries_from_chain(&chain_attendees, &active.tx_sigs, &state.cluster);
        let synced_count = on_chain_event.attendee_count.max(entries.len() as u64);
        active.current = Some(ActiveEvent {
            event_id: on_chain_event.event_id.clone(),
            organizer_pubkey: on_chain_event.organizer,
            event_pda,
            count: synced_count,
            last_attendee: entries.first().map(|a| a.attendee_short.clone()),
            recent: entries,
        });
        active.latest_qr = None;
        active.rotate_seq = active.rotate_seq.wrapping_add(1);
        synced_count
    };

    if let Err(e) = save_persisted_active_event(
        &state.active_event_path,
        &event_pda,
        &on_chain_event.event_id,
        &on_chain_event.organizer,
    ) {
        tracing::warn!(error = %e, "Could not persist active event file");
    }

    tracing::info!(
        event_id = %on_chain_event.event_id,
        event_pda = %event_pda_b58,
        activated_by = %encode_pubkey(&organizer),
        count = count,
        "Switched active event"
    );

    Ok(Json(ActivateEventResponse {
        ok: true,
        event_pda: event_pda_b58,
        event_id: on_chain_event.event_id,
        count,
    }))
}

#[derive(Deserialize)]
pub struct PrepareEndEventRequest {
    pub event_pda: String,
    pub organizer: String,
}

#[derive(Serialize)]
pub struct PrepareEndEventResponse {
    pub transaction_b64: String,
    pub event_pda: String,
    pub event_id: String,
}

/// `POST /api/events/end/prepare` — build an unsigned `set_event_active(false)` transaction
/// for an authorized admin who is also the event's on-chain organizer.
pub async fn prepare_end_event(
    State(state): State<SharedState>,
    Json(req): Json<PrepareEndEventRequest>,
) -> Result<Json<PrepareEndEventResponse>, (StatusCode, Json<serde_json::Value>)> {
    let organizer = decode_pubkey(&req.organizer)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid organizer pubkey: {e}")))?;

    if !state.is_admin(&organizer) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Connected wallet is not authorized to end events (not in ADMIN_PUBKEYS)",
        ));
    }

    let event_pda = decode_pubkey(&req.event_pda)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid event_pda: {e}")))?;
    let event_pda_b58 = encode_pubkey(&event_pda);

    let on_chain_event = state
        .rpc
        .fetch_event_account(&state.program_id, &event_pda)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Devnet RPC error: {e}")))?
        .ok_or_else(|| {
            api_err(
                StatusCode::NOT_FOUND,
                format!("EventAccount '{event_pda_b58}' not found on-chain"),
            )
        })?;

    if on_chain_event.device_pubkey != state.device_pubkey {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "EventAccount does not belong to this AttendSol device",
        ));
    }

    if on_chain_event.organizer != organizer {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Connected wallet is not the on-chain organizer for this event; use Standby stop instead",
        ));
    }

    let blockhash = state
        .rpc
        .get_latest_blockhash()
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("Devnet RPC error: {e}")))?;

    let unsigned_tx = build_unsigned_set_event_active_tx(
        &state.program_id,
        &organizer,
        &event_pda,
        false,
        &blockhash,
    )
    .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok(Json(PrepareEndEventResponse {
        transaction_b64: B64_STD.encode(unsigned_tx),
        event_pda: event_pda_b58,
        event_id: on_chain_event.event_id,
    }))
}

#[derive(Deserialize)]
pub struct EndEventRequest {
    pub signed_tx_b64: String,
    pub event_pda: String,
    pub organizer: String,
}

#[derive(Serialize)]
pub struct EndEventResponse {
    pub ok: bool,
    pub tx_signature: String,
    pub explorer_url: String,
    pub event_pda: String,
    pub standby: bool,
}

/// `POST /api/events/end` — validate, broadcast, confirm `set_event_active(false)` tx,
/// and transition to Standby if the ended event was currently active.
pub async fn end_event(
    State(state): State<SharedState>,
    Json(req): Json<EndEventRequest>,
) -> Result<Json<EndEventResponse>, (StatusCode, Json<serde_json::Value>)> {
    let organizer = decode_pubkey(&req.organizer)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid organizer pubkey: {e}")))?;

    if !state.is_admin(&organizer) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Connected wallet is not authorized to end events (not in ADMIN_PUBKEYS)",
        ));
    }

    let event_pda = decode_pubkey(&req.event_pda)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid event_pda: {e}")))?;
    let event_pda_b58 = encode_pubkey(&event_pda);

    validate_set_event_active_tx(
        &req.signed_tx_b64,
        &state.program_id,
        &event_pda,
        &organizer,
        false,
    )
    .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    let tx_sig = state
        .rpc
        .send_signed_transaction(&req.signed_tx_b64)
        .await
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, e))?;

    state
        .rpc
        .confirm_transaction(&tx_sig)
        .await
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, e))?;

    state.rpc.invalidate_events_cache().await;

    let (was_current, standby) = {
        let mut active = state.active.write().await;
        let was_current = active
            .current
            .as_ref()
            .is_some_and(|cur| cur.event_pda == event_pda);
        if was_current {
            active.current = None;
            active.latest_qr = None;
        }
        (was_current, active.current.is_none())
    };

    if was_current {
        if let Err(e) = save_persisted_standby(&state.active_event_path) {
            tracing::warn!(error = %e, "Could not persist standby state file");
        }
    }

    let explorer = explorer_tx_url(&tx_sig, &state.cluster);

    tracing::info!(
        event_pda = %event_pda_b58,
        organizer = %encode_pubkey(&organizer),
        tx = %tx_sig,
        standby = standby,
        "Closed event on-chain via set_event_active(false)"
    );

    Ok(Json(EndEventResponse {
        ok: true,
        tx_signature: tx_sig,
        explorer_url: explorer,
        event_pda: event_pda_b58,
        standby,
    }))
}

#[derive(Deserialize)]
pub struct StopEventRequest {
    pub organizer: String,
    pub timestamp: i64,
    pub signature_b64: String,
}

#[derive(Serialize)]
pub struct StopEventResponse {
    pub ok: bool,
    pub standby: bool,
}

/// `POST /api/events/stop` — put the terminal into Standby mode after verifying an admin wallet signature.
pub async fn stop_event(
    State(state): State<SharedState>,
    Json(req): Json<StopEventRequest>,
) -> Result<Json<StopEventResponse>, (StatusCode, Json<serde_json::Value>)> {
    let organizer = decode_pubkey(&req.organizer)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid organizer pubkey: {e}")))?;

    if !state.is_admin(&organizer) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Connected wallet is not authorized to stop events (not in ADMIN_PUBKEYS)",
        ));
    }

    let now = now_unix();
    if (now - req.timestamp).abs() > MAX_ACTIVATE_SKEW_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "Stop timestamp expired or too far in the future (allowed +/-{MAX_ACTIVATE_SKEW_SECS}s)"
            ),
        ));
    }

    let sig_bytes = decode_signature_b64(&req.signature_b64)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid signature_b64: {e}")))?;

    let challenge = format!("attend-sol:stop:{}", req.timestamp);
    verify_ed25519_signature(&organizer, challenge.as_bytes(), &sig_bytes)
        .map_err(|_| api_err(StatusCode::UNAUTHORIZED, "Invalid organizer wallet signature"))?;

    record_or_reject_admin_sig(&state, sig_bytes, now).await?;

    {
        let mut active = state.active.write().await;
        active.current = None;
        active.latest_qr = None;
    }

    if let Err(e) = save_persisted_standby(&state.active_event_path) {
        tracing::warn!(error = %e, "Could not persist standby state file");
    }

    tracing::info!(
        stopped_by = %encode_pubkey(&organizer),
        "Stopped active event; terminal entered Standby mode"
    );

    Ok(Json(StopEventResponse {
        ok: true,
        standby: true,
    }))
}

#[derive(Deserialize)]
pub struct EspQrReportRequest {
    pub e: String,
    pub t: i64,
    #[serde(deserialize_with = "deserialize_u64_from_string_or_int")]
    pub n: u64,
    pub s: String,
}

/// `POST /api/esp-qr` — accept a hardware-signed rotating QR payload from the ESP32-S3.
/// Verified strictly against `DEVICE_PUBKEY` so only the physical terminal can update the mirror.
pub async fn esp_report_qr(
    State(state): State<SharedState>,
    Json(req): Json<EspQrReportRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let (active_event_id, active_event_pda) = {
        let active = state.active.read().await;
        match &active.current {
            Some(ev) => (ev.event_id.clone(), ev.event_pda),
            None => {
                return Err(api_err(
                    StatusCode::BAD_REQUEST,
                    "No active event right now",
                ));
            }
        }
    };

    if req.e != active_event_id {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "Event mismatch: QR is for '{}', active event is '{}'",
                req.e, active_event_id
            ),
        ));
    }

    let now = now_unix();
    let age = now - req.t;
    if age < -MAX_FUTURE_SKEW_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "QR timestamp is in the future (check ESP32 SNTP clock)",
        ));
    }
    if age > MAX_QR_CLAIM_AGE_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!("QR payload expired ({age}s old, max {MAX_QR_CLAIM_AGE_SECS}s)"),
        ));
    }

    let sig_bytes = decode_signature(&req.s)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid QR signature: {e}")))?;
    let message = build_attendance_message(&req.e, req.t, req.n);
    verify_device_signature(&state.device_pubkey, message.as_bytes(), &sig_bytes)
        .map_err(|e| api_err(StatusCode::UNAUTHORIZED, e))?;

    let event_pda_b58 = encode_pubkey(&active_event_pda);
    let nonce_key = (event_pda_b58, req.n);
    let sig_b64url = B64_URL.encode(sig_bytes);

    {
        let mut active = state.active.write().await;
        prune_claimed_nonces(&mut active.claimed_nonces, now);
        if let Some(entry) = active.claimed_nonces.get(&nonce_key) {
            if entry.status == NonceStatus::Burned {
                return Err(api_err(
                    StatusCode::CONFLICT,
                    "This single-use QR nonce has already been burned.",
                ));
            }
        }

        let still_same_active = active
            .current
            .as_ref()
            .is_some_and(|ev| ev.event_id == req.e);
        if !still_same_active {
            return Err(api_err(
                StatusCode::BAD_REQUEST,
                "Active event changed while verifying QR report",
            ));
        }

        let is_older = active
            .latest_qr
            .as_ref()
            .is_some_and(|existing| existing.event_id == req.e && req.t < existing.timestamp);
        if !is_older {
            active.latest_qr = Some(LatestDeviceQr {
                event_id: req.e,
                timestamp: req.t,
                nonce: req.n,
                signature_b64url: sig_b64url,
                reported_at: now,
            });
        }
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct AdminAuthRequest {
    pub organizer: String,
    pub timestamp: i64,
    pub signature_b64: String,
}

#[derive(Debug, Serialize)]
pub struct AdminAuthResponse {
    pub ok: bool,
    pub token: String,
    pub admin: String,
    pub expires_in_secs: i64,
}

fn no_store_headers() -> [(header::HeaderName, &'static str); 2] {
    [
        (
            header::CACHE_CONTROL,
            "no-store, no-cache, must-revalidate",
        ),
        (header::PRAGMA, "no-cache"),
    ]
}

/// `POST /api/admin/auth` — authenticate an `ADMIN_PUBKEYS` wallet via signed Ed25519 challenge
/// and issue a short-lived in-memory bearer token for admin-only endpoints (such as `/api/admin/qr`).
pub async fn admin_auth(
    State(state): State<SharedState>,
    Json(req): Json<AdminAuthRequest>,
) -> Result<([(header::HeaderName, &'static str); 2], Json<AdminAuthResponse>), (StatusCode, Json<serde_json::Value>)> {
    let organizer = decode_pubkey(&req.organizer)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid organizer pubkey: {e}")))?;

    if !state.is_admin(&organizer) {
        return Err(api_err(
            StatusCode::FORBIDDEN,
            "Connected wallet is not authorized as an admin (not in ADMIN_PUBKEYS)",
        ));
    }

    let now = now_unix();
    if (now - req.timestamp).abs() > MAX_ACTIVATE_SKEW_SECS {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            format!(
                "Admin sign-in timestamp expired or too far in the future (allowed +/-{MAX_ACTIVATE_SKEW_SECS}s)"
            ),
        ));
    }

    let sig_bytes = decode_signature_b64(&req.signature_b64)
        .map_err(|e| api_err(StatusCode::BAD_REQUEST, format!("Invalid signature_b64: {e}")))?;

    let organizer_b58 = encode_pubkey(&organizer);
    let challenge = format!("attend-sol:admin-auth:{organizer_b58}:{}", req.timestamp);
    verify_ed25519_signature(&organizer, challenge.as_bytes(), &sig_bytes)
        .map_err(|_| api_err(StatusCode::UNAUTHORIZED, "Invalid admin wallet signature"))?;

    record_or_reject_admin_sig(&state, sig_bytes, now).await?;

    let mut token_bytes = [0u8; 32];
    getrandom::getrandom(&mut token_bytes)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("RNG error: {e}")))?;
    let token = B64_URL.encode(token_bytes);

    {
        let mut active = state.active.write().await;
        active.admin_sessions.retain(|_, sess| sess.expires_at > now);
        if active.admin_sessions.len() >= MAX_ADMIN_SESSIONS {
            return Err(api_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Server busy: admin session limit reached. Please retry shortly.",
            ));
        }
        active.admin_sessions.insert(
            token.clone(),
            AdminSession {
                pubkey: organizer,
                expires_at: now + ADMIN_SESSION_TTL_SECS,
            },
        );
    }

    tracing::info!(admin = %organizer_b58, "Authenticated admin QR session");

    Ok((
        no_store_headers(),
        Json(AdminAuthResponse {
            ok: true,
            token,
            admin: organizer_b58,
            expires_in_secs: ADMIN_SESSION_TTL_SECS,
        }),
    ))
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?.trim();
    let (scheme, token) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

async fn require_admin_session(
    state: &SharedState,
    headers: &HeaderMap,
    now: i64,
) -> Result<[u8; 32], (StatusCode, Json<serde_json::Value>)> {
    let token = extract_bearer_token(headers).ok_or_else(|| {
        api_err(
            StatusCode::UNAUTHORIZED,
            "Admin sign-in required. Sign the admin challenge with an authorized wallet.",
        )
    })?;

    let active = state.active.read().await;
    let Some(sess) = active.admin_sessions.get(token) else {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "Admin session invalid or signed out. Please sign in again.",
        ));
    };
    if sess.expires_at <= now || !state.is_admin(&sess.pubkey) {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "Admin session expired. Please sign in again.",
        ));
    }
    Ok(sess.pubkey)
}

/// `POST /api/admin/logout` — revoke the current admin bearer token.
pub async fn admin_logout(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Json<serde_json::Value> {
    if let Some(token) = extract_bearer_token(&headers) {
        let mut active = state.active.write().await;
        active.admin_sessions.remove(token);
    }
    Json(serde_json::json!({ "ok": true }))
}

fn resolve_public_base_url(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(base) = &state.public_base_url {
        return base.clone();
    }

    let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| {
            !h.is_empty()
                && h.len() <= 253
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        })
    else {
        return String::new();
    };

    let forwarded_proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(str::trim)
        .filter(|p| *p == "https" || *p == "http");

    let origin_proto = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(|o| {
            if o.starts_with("https://") {
                Some("https")
            } else if o.starts_with("http://") {
                Some("http")
            } else {
                None
            }
        });

    let scheme = forwarded_proto.or(origin_proto).unwrap_or_else(|| {
        if host.starts_with("localhost")
            || host.starts_with("127.0.0.1")
            || host.starts_with("[::1]")
        {
            "http"
        } else {
            "https"
        }
    });

    format!("{scheme}://{host}")
}

/// Render a QR code into a compact crisp SVG with horizontal run-length path merging.
pub fn render_qr_svg(data: &str) -> Result<String, String> {
    use std::fmt::Write;

    let qr = QrCode::encode_text(data, QrCodeEcc::Medium)
        .map_err(|e| format!("QR encode error: {e:?}"))?;
    let border: i32 = 2;
    let size = qr.size();
    let dim = size + border * 2;
    let mut path = String::with_capacity((size * size * 2) as usize);

    for y in 0..size {
        let mut x = 0;
        while x < size {
            if qr.get_module(x, y) {
                let start_x = x;
                while x < size && qr.get_module(x, y) {
                    x += 1;
                }
                let run = x - start_x;
                let _ = write!(path, "M{},{}h{run}v1h-{run}z", start_x + border, y + border);
            } else {
                x += 1;
            }
        }
    }

    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" shape-rendering=\"crispEdges\"><rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/><path d=\"{path}\" fill=\"#000000\"/></svg>"
    ))
}

#[derive(Debug, Serialize)]
pub struct AdminQrResponse {
    pub active: bool,
    pub available: bool,
    pub event_id: Option<String>,
    pub event_pda: Option<String>,
    pub count: u64,
    pub last_attendee: Option<String>,
    pub timestamp: Option<i64>,
    pub nonce: Option<String>,
    pub claim_expires_in_secs: Option<i64>,
    pub rotate_in_secs: Option<i64>,
    pub qr_url: Option<String>,
    pub qr_svg: Option<String>,
}

/// `GET /api/admin/qr` — return the latest hardware-signed QR SVG exclusively to authenticated admins.
pub async fn admin_qr(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> Result<([(header::HeaderName, &'static str); 2], Json<AdminQrResponse>), (StatusCode, Json<serde_json::Value>)> {
    let now = now_unix();
    let _admin_pubkey = require_admin_session(&state, &headers, now).await?;

    let (ev_opt, qr_opt) = {
        let active = state.active.read().await;
        (active.current.clone(), active.latest_qr.clone())
    };

    let Some(ev) = ev_opt else {
        return Ok((
            no_store_headers(),
            Json(AdminQrResponse {
                active: false,
                available: false,
                event_id: None,
                event_pda: None,
                count: 0,
                last_attendee: None,
                timestamp: None,
                nonce: None,
                claim_expires_in_secs: None,
                rotate_in_secs: None,
                qr_url: None,
                qr_svg: None,
            }),
        ));
    };

    let event_pda_b58 = encode_pubkey(&ev.event_pda);

    let Some(qr) = qr_opt.filter(|q| q.event_id == ev.event_id) else {
        return Ok((
            no_store_headers(),
            Json(AdminQrResponse {
                active: true,
                available: false,
                event_id: Some(ev.event_id),
                event_pda: Some(event_pda_b58),
                count: ev.count,
                last_attendee: ev.last_attendee,
                timestamp: None,
                nonce: None,
                claim_expires_in_secs: None,
                rotate_in_secs: None,
                qr_url: None,
                qr_svg: None,
            }),
        ));
    };

    let age = now - qr.timestamp;
    if !(-MAX_FUTURE_SKEW_SECS..=MAX_QR_CLAIM_AGE_SECS).contains(&age) {
        return Ok((
            no_store_headers(),
            Json(AdminQrResponse {
                active: true,
                available: false,
                event_id: Some(ev.event_id),
                event_pda: Some(event_pda_b58),
                count: ev.count,
                last_attendee: ev.last_attendee,
                timestamp: None,
                nonce: None,
                claim_expires_in_secs: None,
                rotate_in_secs: None,
                qr_url: None,
                qr_svg: None,
            }),
        ));
    }

    let base_url = resolve_public_base_url(&state, &headers);
    let qr_url = format!(
        "{base_url}/a?e={}&t={}&n={}&s={}",
        qr.event_id, qr.timestamp, qr.nonce, qr.signature_b64url
    );
    let qr_svg = render_qr_svg(&qr_url)
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    Ok((
        no_store_headers(),
        Json(AdminQrResponse {
            active: true,
            available: true,
            event_id: Some(ev.event_id),
            event_pda: Some(event_pda_b58),
            count: ev.count,
            last_attendee: ev.last_attendee,
            timestamp: Some(qr.timestamp),
            nonce: Some(qr.nonce.to_string()),
            claim_expires_in_secs: Some((MAX_QR_CLAIM_AGE_SECS - age).max(0)),
            rotate_in_secs: Some((QR_ROTATE_INTERVAL_SECS - age).max(0)),
            qr_url: Some(qr_url),
            qr_svg: Some(qr_svg),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::solana::sign_single_signer_legacy_tx;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_state(device_sk: &SigningKey, admin_pk: [u8; 32]) -> SharedState {
        let program_id = [11u8; 32];
        let organizer_pubkey = [22u8; 32];
        let device_pubkey = device_sk.verifying_key().to_bytes();
        let event_id = "d3p26".to_string();
        let (event_pda, _) = derive_event_pda(&program_id, &organizer_pubkey, &event_id);
        let admin_pubkeys = vec![organizer_pubkey, admin_pk];

        Arc::new(AppState {
            rpc: SolanaRpcClient::new("http://127.0.0.1:1".to_string()),
            program_id,
            device_pubkey,
            admin_pubkeys,
            cluster: "devnet".to_string(),
            public_base_url: None,
            active_event_path: std::env::temp_dir().join("attend_sol_test_active_event.json"),
            active: RwLock::new(ActiveEventState {
                current: Some(ActiveEvent {
                    event_id,
                    organizer_pubkey,
                    event_pda,
                    count: 3,
                    last_attendee: Some("7xK9..3mP9".to_string()),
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

    fn test_standby_state(device_sk: &SigningKey, admin_pk: [u8; 32]) -> SharedState {
        let state = test_state(device_sk, admin_pk);
        state.active.try_write().unwrap().current = None;
        state
    }

    #[tokio::test]
    async fn test_esp_poll_returns_event_id_and_compact_state() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let state = test_state(&sk, [33u8; 32]);
        let Json(resp) = esp_poll(State(state.clone())).await;
        assert!(resp.active);
        assert_eq!(resp.event_id, "d3p26");
        assert_eq!(resp.count, 3);
        assert_eq!(resp.last, "7xK9..3mP9");
        assert_eq!(resp.rotate_seq, 0);

        state.active.write().await.rotate_seq = 7;
        let Json(resp2) = esp_poll(State(state)).await;
        assert_eq!(resp2.rotate_seq, 7);
        let serialized = serde_json::to_value(&resp2).unwrap();
        assert_eq!(serialized["rotate_seq"], 7);
    }

    #[tokio::test]
    async fn test_esp_poll_health_and_info_in_standby() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let state = test_standby_state(&sk, [33u8; 32]);

        let Json(poll_resp) = esp_poll(State(state.clone())).await;
        assert!(!poll_resp.active);
        assert_eq!(poll_resp.event_id, "");
        assert_eq!(poll_resp.count, 0);
        assert_eq!(poll_resp.last, "");
        assert_eq!(poll_resp.rotate_seq, 0);

        let health_resp = health(State(state.clone())).await.into_response();
        assert_eq!(health_resp.status(), StatusCode::OK);
        let health_bytes = axum::body::to_bytes(health_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let health_json: serde_json::Value = serde_json::from_slice(&health_bytes).unwrap();
        assert_eq!(health_json["active"], false);
        assert!(health_json["event_id"].is_null());
        assert!(health_json["event_pda"].is_null());

        let info_resp = info(State(state)).await.into_response();
        assert_eq!(info_resp.status(), StatusCode::OK);
        let info_bytes = axum::body::to_bytes(info_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let info_json: serde_json::Value = serde_json::from_slice(&info_bytes).unwrap();
        assert_eq!(info_json["active"], false);
        assert!(info_json["event_id"].is_null());
        assert!(info_json["organizer_pubkey"].is_null());
        assert!(info_json["event_pda"].is_null());
        assert_eq!(info_json["count"], 0);
        assert!(info_json["last_attendee"].is_null());
        assert_eq!(info_json["attendees"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_prepare_and_submit_return_400_in_standby() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let state = test_standby_state(&sk, [33u8; 32]);
        let now = now_unix();
        let msg = build_attendance_message("d3p26", now, 1001);
        let sig = B64_URL.encode(sk.sign(msg.as_bytes()).to_bytes());

        let prep_err = prepare_attendance(
            State(state.clone()),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: now,
                n: 1001,
                s: sig,
                attendee: encode_pubkey(&[99u8; 32]),
            }),
        )
        .await
        .err()
        .expect("prepare_attendance must reject in Standby");
        assert_eq!(prep_err.0, StatusCode::BAD_REQUEST);
        assert_eq!(prep_err.1 .0["error"], "No active event right now");

        let sub_err = submit_attendance(
            State(state),
            Json(SubmitRequest {
                signed_tx_b64: B64_STD.encode([1, 2, 3, 4]),
            }),
        )
        .await
        .err()
        .expect("submit_attendance must reject in Standby");
        assert_eq!(sub_err.0, StatusCode::BAD_REQUEST);
        assert_eq!(sub_err.1 .0["error"], "No active event right now");
    }

    #[test]
    fn test_prepare_request_deserializes_string_and_int_nonce() {
        let large_u64 = "18446744073709551615";
        let json_str = serde_json::json!({
            "e": "d3p26",
            "t": 1764259200,
            "n": large_u64,
            "s": "sig",
            "attendee": "att"
        });
        let req_str: PrepareRequest = serde_json::from_value(json_str).unwrap();
        assert_eq!(req_str.n, u64::MAX);

        let json_int = serde_json::json!({
            "e": "d3p26",
            "t": 1764259200,
            "n": 424242u64,
            "s": "sig",
            "attendee": "att"
        });
        let req_int: PrepareRequest = serde_json::from_value(json_int).unwrap();
        assert_eq!(req_int.n, 424242);

        let json_bad = serde_json::json!({
            "e": "d3p26",
            "t": 1764259200,
            "n": "not-a-number",
            "s": "sig",
            "attendee": "att"
        });
        assert!(serde_json::from_value::<PrepareRequest>(json_bad).is_err());

        let json_neg = serde_json::json!({
            "e": "d3p26",
            "t": 1764259200,
            "n": -5,
            "s": "sig",
            "attendee": "att"
        });
        assert!(serde_json::from_value::<PrepareRequest>(json_neg).is_err());
    }

    #[test]
    fn test_parse_admin_pubkeys_and_validate_event_id() {
        let org = [1u8; 32];
        let admin2 = [2u8; 32];
        let raw = format!(" {} , {} , ", encode_pubkey(&org), encode_pubkey(&admin2));
        let parsed = parse_admin_pubkeys(&raw, org).unwrap();
        assert_eq!(parsed, vec![org, admin2]);

        // Empty ADMIN_PUBKEYS still includes organizer
        let parsed_empty = parse_admin_pubkeys("", org).unwrap();
        assert_eq!(parsed_empty, vec![org]);

        // Event ID validation
        assert!(validate_event_id("d3p26").is_ok());
        assert!(validate_event_id("Sol_Hack-2026_01").is_ok()); // 16 chars
        assert!(validate_event_id("").is_err());
        assert!(validate_event_id("12345678901234567").is_err()); // 17 chars
        assert!(validate_event_id("bad:colon").is_err());
        assert!(validate_event_id("bad space").is_err());
    }

    #[tokio::test]
    async fn test_prepare_rejects_expired_and_bad_sig_before_rpc() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let state = test_state(&sk, [33u8; 32]);
        let attendee = encode_pubkey(&[99u8; 32]);

        // Expired timestamp (>45s)
        let stale_ts = now_unix() - 60;
        let msg = build_attendance_message("d3p26", stale_ts, 1001);
        let sig = B64_URL.encode(sk.sign(msg.as_bytes()).to_bytes());
        let err = prepare_attendance(
            State(state.clone()),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: stale_ts,
                n: 1001,
                s: sig,
                attendee: attendee.clone(),
            }),
        )
        .await
        .err()
        .expect("expired QR should fail");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);

        // Wrong device signature
        let rogue = SigningKey::from_bytes(&[6u8; 32]);
        let fresh_ts = now_unix();
        let msg2 = build_attendance_message("d3p26", fresh_ts, 1002);
        let bad_sig = B64_URL.encode(rogue.sign(msg2.as_bytes()).to_bytes());
        let err2 = prepare_attendance(
            State(state.clone()),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: fresh_ts,
                n: 1002,
                s: bad_sig,
                attendee: attendee.clone(),
            }),
        )
        .await
        .err()
        .expect("rogue signature should fail");
        assert_eq!(err2.0, StatusCode::UNAUTHORIZED);

        // Wrong event ID
        let err3 = prepare_attendance(
            State(state),
            Json(PrepareRequest {
                e: "other-event".into(),
                t: fresh_ts,
                n: 1002,
                s: B64_URL.encode([0u8; 64]),
                attendee,
            }),
        )
        .await
        .err()
        .expect("wrong event id should fail");
        assert_eq!(err3.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_submit_attendance_rejects_invalid_tx_before_rpc() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let state = test_state(&sk, [33u8; 32]);

        let err = submit_attendance(
            State(state),
            Json(SubmitRequest {
                signed_tx_b64: B64_STD.encode([1, 2, 3, 4]),
            }),
        )
        .await
        .err()
        .expect("malformed tx must be rejected before RPC");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_prepare_rejects_qr_older_than_15s_claim_window() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let state = test_state(&sk, [33u8; 32]);
        let attendee = encode_pubkey(&[99u8; 32]);

        let ts_20s_old = now_unix() - 20;
        let msg = build_attendance_message("d3p26", ts_20s_old, 2020);
        let sig = B64_URL.encode(sk.sign(msg.as_bytes()).to_bytes());
        let err = prepare_attendance(
            State(state),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: ts_20s_old,
                n: 2020,
                s: sig,
                attendee,
            }),
        )
        .await
        .err()
        .expect("QR older than 15s claim window must be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        let err_msg = err.1 .0["error"].as_str().unwrap_or("");
        assert!(
            err_msg.contains("QR scan window expired") && err_msg.contains("max 15s"),
            "unexpected error message: {err_msg}"
        );
    }

    #[tokio::test]
    async fn test_single_use_nonce_locking_and_burn_conflicts() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let state = test_state(&sk, [33u8; 32]);
        let wallet_a_sk = SigningKey::from_bytes(&[41u8; 32]);
        let wallet_b_sk = SigningKey::from_bytes(&[42u8; 32]);
        let wallet_a = wallet_a_sk.verifying_key().to_bytes();
        let wallet_b = wallet_b_sk.verifying_key().to_bytes();
        let wallet_a_b58 = encode_pubkey(&wallet_a);
        let wallet_b_b58 = encode_pubkey(&wallet_b);
        let event_pda = state.active.read().await.current.as_ref().unwrap().event_pda;
        let event_pda_b58 = encode_pubkey(&event_pda);

        let now = now_unix();
        let nonce = 7777u64;
        let msg = build_attendance_message("d3p26", now, nonce);
        let sig_bytes = sk.sign(msg.as_bytes()).to_bytes();
        let sig = B64_URL.encode(sig_bytes);

        // Seed expired claimed (>110s), expired burned (>110s), and fresh burned (<=110s) entries.
        {
            let mut active = state.active.write().await;
            active.claimed_nonces.insert(
                (event_pda_b58.clone(), 1111),
                ClaimedNonce {
                    attendee: wallet_a_b58.clone(),
                    qr_timestamp: now - 150,
                    claimed_at: now - 150,
                    status: NonceStatus::Claimed,
                },
            );
            active.claimed_nonces.insert(
                (event_pda_b58.clone(), 2222),
                ClaimedNonce {
                    attendee: wallet_a_b58.clone(),
                    qr_timestamp: now - 150,
                    claimed_at: now - 150,
                    status: NonceStatus::Burned,
                },
            );
            active.claimed_nonces.insert(
                (event_pda_b58.clone(), 3333),
                ClaimedNonce {
                    attendee: wallet_a_b58.clone(),
                    qr_timestamp: now - 30,
                    claimed_at: now - 30,
                    status: NonceStatus::Burned,
                },
            );
        }

        // Wallet A claims nonce 7777 (fails downstream at dummy RPC blockhash with 502 after locking).
        let err_a = prepare_attendance(
            State(state.clone()),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: now,
                n: nonce,
                s: sig.clone(),
                attendee: wallet_a_b58.clone(),
            }),
        )
        .await
        .err()
        .expect("dummy RPC should fail after nonce claim");
        assert_eq!(err_a.0, StatusCode::BAD_GATEWAY);

        // Verify pruning: both expired Claimed and expired Burned (>110s) pruned; fresh Burned kept.
        {
            let active = state.active.read().await;
            assert!(!active.claimed_nonces.contains_key(&(event_pda_b58.clone(), 1111)));
            assert!(!active.claimed_nonces.contains_key(&(event_pda_b58.clone(), 2222)));
            assert!(active.claimed_nonces.contains_key(&(event_pda_b58.clone(), 3333)));
            let claimed = active
                .claimed_nonces
                .get(&(event_pda_b58.clone(), nonce))
                .expect("nonce should be claimed by Wallet A");
            assert_eq!(claimed.attendee, wallet_a_b58);
            assert_eq!(claimed.qr_timestamp, now);
            assert_eq!(claimed.status, NonceStatus::Claimed);
        }

        // Wallet B calling prepare_attendance with the same nonce must get 409 Conflict.
        let err_b_prep = prepare_attendance(
            State(state.clone()),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: now,
                n: nonce,
                s: sig.clone(),
                attendee: wallet_b_b58.clone(),
            }),
        )
        .await
        .err()
        .expect("Wallet B prepare must fail with 409 Conflict");
        assert_eq!(err_b_prep.0, StatusCode::CONFLICT);

        // Wallet B calling submit_attendance with a signed tx for the claimed nonce must get 409 Conflict.
        let (att_pda_b, _) = derive_attendance_pda(&state.program_id, &event_pda, &wallet_b);
        let tx_b = sign_single_signer_legacy_tx(
            &build_unsigned_attendance_tx(
                &state.program_id,
                &event_pda,
                &att_pda_b,
                &wallet_b,
                &state.device_pubkey,
                &sig_bytes,
                msg.as_bytes(),
                now,
                nonce,
                &[3u8; 32],
            )
            .unwrap(),
            &wallet_b_sk,
        );
        let err_b_sub = submit_attendance(
            State(state.clone()),
            Json(SubmitRequest {
                signed_tx_b64: B64_STD.encode(&tx_b),
            }),
        )
        .await
        .err()
        .expect("Wallet B submit must fail with 409 Conflict");
        assert_eq!(err_b_sub.0, StatusCode::CONFLICT);

        // Mark nonce as burned (as after confirm_transaction succeeds).
        {
            let mut active = state.active.write().await;
            active.claimed_nonces.insert(
                (event_pda_b58.clone(), nonce),
                ClaimedNonce {
                    attendee: wallet_a_b58.clone(),
                    qr_timestamp: now,
                    claimed_at: now,
                    status: NonceStatus::Burned,
                },
            );
        }

        // Both Wallet A and Wallet B must get 409 Conflict on prepare_attendance & submit_attendance.
        let err_a_burned_prep = prepare_attendance(
            State(state.clone()),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: now,
                n: nonce,
                s: sig.clone(),
                attendee: wallet_a_b58,
            }),
        )
        .await
        .err()
        .expect("burned nonce prepare for Wallet A must fail with 409");
        assert_eq!(err_a_burned_prep.0, StatusCode::CONFLICT);

        let err_b_burned_prep = prepare_attendance(
            State(state.clone()),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: now,
                n: nonce,
                s: sig,
                attendee: wallet_b_b58,
            }),
        )
        .await
        .err()
        .expect("burned nonce prepare for Wallet B must fail with 409");
        assert_eq!(err_b_burned_prep.0, StatusCode::CONFLICT);

        let (att_pda_a, _) = derive_attendance_pda(&state.program_id, &event_pda, &wallet_a);
        let tx_a = sign_single_signer_legacy_tx(
            &build_unsigned_attendance_tx(
                &state.program_id,
                &event_pda,
                &att_pda_a,
                &wallet_a,
                &state.device_pubkey,
                &sig_bytes,
                msg.as_bytes(),
                now,
                nonce,
                &[3u8; 32],
            )
            .unwrap(),
            &wallet_a_sk,
        );
        let err_a_burned_sub = submit_attendance(
            State(state.clone()),
            Json(SubmitRequest {
                signed_tx_b64: B64_STD.encode(&tx_a),
            }),
        )
        .await
        .err()
        .expect("burned nonce submit for Wallet A must fail with 409");
        assert_eq!(err_a_burned_sub.0, StatusCode::CONFLICT);

        let err_b_burned_sub = submit_attendance(
            State(state),
            Json(SubmitRequest {
                signed_tx_b64: B64_STD.encode(&tx_b),
            }),
        )
        .await
        .err()
        .expect("burned nonce submit for Wallet B must fail with 409");
        assert_eq!(err_b_burned_sub.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn test_submit_requires_claim_handles_submitting_state_and_rolls_back_on_send_err() {
        let device_sk = SigningKey::from_bytes(&[5u8; 32]);
        let state = test_state(&device_sk, [33u8; 32]);
        let wallet_sk = SigningKey::from_bytes(&[51u8; 32]);
        let wallet_pk = wallet_sk.verifying_key().to_bytes();
        let wallet_b58 = encode_pubkey(&wallet_pk);
        let event_pda = state.active.read().await.current.as_ref().unwrap().event_pda;
        let event_pda_b58 = encode_pubkey(&event_pda);

        let now = now_unix();
        let nonce = 8888u64;
        let msg = build_attendance_message("d3p26", now, nonce);
        let sig_bytes = device_sk.sign(msg.as_bytes()).to_bytes();
        let (att_pda, _) = derive_attendance_pda(&state.program_id, &event_pda, &wallet_pk);

        let signed_tx = sign_single_signer_legacy_tx(
            &build_unsigned_attendance_tx(
                &state.program_id,
                &event_pda,
                &att_pda,
                &wallet_pk,
                &state.device_pubkey,
                &sig_bytes,
                msg.as_bytes(),
                now,
                nonce,
                &[4u8; 32],
            )
            .unwrap(),
            &wallet_sk,
        );
        let tx_b64 = B64_STD.encode(&signed_tx);

        // 1. Direct /api/submit without prior /api/prepare claim MUST be rejected
        let err_unclaimed = submit_attendance(
            State(state.clone()),
            Json(SubmitRequest {
                signed_tx_b64: tx_b64.clone(),
            }),
        )
        .await
        .err()
        .expect("unclaimed nonce must be rejected on /api/submit");
        assert_eq!(err_unclaimed.0, StatusCode::BAD_REQUEST);

        // 2. Claimed with mismatched qr_timestamp MUST get 409 Conflict
        {
            let mut active = state.active.write().await;
            active.claimed_nonces.insert(
                (event_pda_b58.clone(), nonce),
                ClaimedNonce {
                    attendee: wallet_b58.clone(),
                    qr_timestamp: now - 1,
                    claimed_at: now,
                    status: NonceStatus::Claimed,
                },
            );
        }
        let err_ts_mismatch = submit_attendance(
            State(state.clone()),
            Json(SubmitRequest {
                signed_tx_b64: tx_b64.clone(),
            }),
        )
        .await
        .err()
        .expect("qr_timestamp mismatch must return 409");
        assert_eq!(err_ts_mismatch.0, StatusCode::CONFLICT);

        // 3. While status == Submitting, both prepare and submit MUST get 409 Conflict
        {
            let mut active = state.active.write().await;
            active.claimed_nonces.insert(
                (event_pda_b58.clone(), nonce),
                ClaimedNonce {
                    attendee: wallet_b58.clone(),
                    qr_timestamp: now,
                    claimed_at: now,
                    status: NonceStatus::Submitting,
                },
            );
        }
        let err_submitting = submit_attendance(
            State(state.clone()),
            Json(SubmitRequest {
                signed_tx_b64: tx_b64.clone(),
            }),
        )
        .await
        .err()
        .expect("concurrent Submitting nonce must return 409");
        assert_eq!(err_submitting.0, StatusCode::CONFLICT);

        let err_prep_submitting = prepare_attendance(
            State(state.clone()),
            Json(PrepareRequest {
                e: "d3p26".into(),
                t: now,
                n: nonce,
                s: B64_URL.encode(sig_bytes),
                attendee: wallet_b58.clone(),
            }),
        )
        .await
        .err()
        .expect("prepare on Submitting nonce must return 409");
        assert_eq!(err_prep_submitting.0, StatusCode::CONFLICT);

        // 4. Claimed -> Submitting -> send_signed_transaction fails against dummy RPC -> rolled back to Claimed
        {
            let mut active = state.active.write().await;
            active.claimed_nonces.insert(
                (event_pda_b58.clone(), nonce),
                ClaimedNonce {
                    attendee: wallet_b58.clone(),
                    qr_timestamp: now,
                    claimed_at: now,
                    status: NonceStatus::Claimed,
                },
            );
        }
        let err_rpc = submit_attendance(
            State(state.clone()),
            Json(SubmitRequest {
                signed_tx_b64: tx_b64,
            }),
        )
        .await
        .err()
        .expect("dummy RPC send must fail");
        assert_eq!(err_rpc.0, StatusCode::BAD_REQUEST);

        let active = state.active.read().await;
        let entry = active
            .claimed_nonces
            .get(&(event_pda_b58, nonce))
            .expect("entry must still exist after rollback");
        assert_eq!(entry.status, NonceStatus::Claimed);
    }

    #[tokio::test]
    async fn test_admin_signature_replay_protection_on_activate_and_stop() {
        let device_sk = SigningKey::from_bytes(&[5u8; 32]);
        let admin_sk = SigningKey::from_bytes(&[7u8; 32]);
        let admin_b58 = encode_pubkey(&admin_sk.verifying_key().to_bytes());
        let state = test_state(&device_sk, admin_sk.verifying_key().to_bytes());
        let event_pda_b58 =
            encode_pubkey(&state.active.read().await.current.as_ref().unwrap().event_pda);

        let now = now_unix();

        // Seed an expired admin sig (>130s old) to verify pruning.
        let expired_sig = [0xAAu8; 64];
        state
            .active
            .write()
            .await
            .used_admin_sigs
            .insert(expired_sig, now - ADMIN_SIG_RETENTION_SECS - 10);

        // 1. activate_event: first call verifies & records sig (then fails on dummy RPC with 502)
        let act_challenge = format!("attend-sol:activate:{event_pda_b58}:{now}");
        let act_sig_b64 = B64_STD.encode(admin_sk.sign(act_challenge.as_bytes()).to_bytes());
        let first_act = activate_event(
            State(state.clone()),
            Json(ActivateEventRequest {
                event_pda: event_pda_b58.clone(),
                organizer: admin_b58.clone(),
                timestamp: now,
                signature_b64: act_sig_b64.clone(),
            }),
        )
        .await
        .err()
        .expect("dummy RPC should fail after recording admin sig");
        assert_eq!(first_act.0, StatusCode::BAD_GATEWAY);

        // Expired sig must have been pruned
        assert!(
            !state
                .active
                .read()
                .await
                .used_admin_sigs
                .contains_key(&expired_sig)
        );

        // Replaying exact same activate signature MUST return 409 Conflict
        let replay_act = activate_event(
            State(state.clone()),
            Json(ActivateEventRequest {
                event_pda: event_pda_b58,
                organizer: admin_b58.clone(),
                timestamp: now,
                signature_b64: act_sig_b64,
            }),
        )
        .await
        .err()
        .expect("replayed activate signature must return 409 Conflict");
        assert_eq!(replay_act.0, StatusCode::CONFLICT);

        // 2. stop_event: first call succeeds, replay MUST return 409 Conflict
        let stop_challenge = format!("attend-sol:stop:{now}");
        let stop_sig_b64 = B64_STD.encode(admin_sk.sign(stop_challenge.as_bytes()).to_bytes());
        let ok_stop = stop_event(
            State(state.clone()),
            Json(StopEventRequest {
                organizer: admin_b58.clone(),
                timestamp: now,
                signature_b64: stop_sig_b64.clone(),
            }),
        )
        .await
        .unwrap();
        assert!(ok_stop.0.ok);

        let replay_stop = stop_event(
            State(state),
            Json(StopEventRequest {
                organizer: admin_b58,
                timestamp: now,
                signature_b64: stop_sig_b64,
            }),
        )
        .await
        .err()
        .expect("replayed stop signature must return 409 Conflict");
        assert_eq!(replay_stop.0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn test_admin_auth_guards_event_management_endpoints() {
        let device_sk = SigningKey::from_bytes(&[5u8; 32]);
        let admin_sk = SigningKey::from_bytes(&[7u8; 32]);
        let non_admin_sk = SigningKey::from_bytes(&[8u8; 32]);
        let state = test_state(&device_sk, admin_sk.verifying_key().to_bytes());

        let non_admin_b58 = encode_pubkey(&non_admin_sk.verifying_key().to_bytes());
        let admin_b58 = encode_pubkey(&admin_sk.verifying_key().to_bytes());
        let event_pda_b58 = encode_pubkey(&state.active.read().await.current.as_ref().unwrap().event_pda);

        // prepare_event rejects non-admin
        let err_prep = prepare_event(
            State(state.clone()),
            Json(PrepareEventRequest {
                event_id: "new_ev".into(),
                organizer: non_admin_b58.clone(),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_prep.0, StatusCode::FORBIDDEN);

        // prepare_event rejects invalid event_id even for admin
        let err_id = prepare_event(
            State(state.clone()),
            Json(PrepareEventRequest {
                event_id: "bad:id".into(),
                organizer: admin_b58.clone(),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_id.0, StatusCode::BAD_REQUEST);

        // create_event rejects non-admin
        let err_create = create_event(
            State(state.clone()),
            Json(CreateEventRequest {
                signed_tx_b64: B64_STD.encode([0u8; 10]),
                event_id: "new_ev".into(),
                organizer: non_admin_b58.clone(),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_create.0, StatusCode::FORBIDDEN);

        // activate_event rejects non-admin
        let now = now_unix();
        let challenge = format!("attend-sol:activate:{event_pda_b58}:{now}");
        let non_admin_sig = B64_STD.encode(non_admin_sk.sign(challenge.as_bytes()).to_bytes());
        let err_act_forbid = activate_event(
            State(state.clone()),
            Json(ActivateEventRequest {
                event_pda: event_pda_b58.clone(),
                organizer: non_admin_b58,
                timestamp: now,
                signature_b64: non_admin_sig,
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_act_forbid.0, StatusCode::FORBIDDEN);

        // activate_event rejects expired timestamp for admin
        let old_ts = now - 120;
        let old_challenge = format!("attend-sol:activate:{event_pda_b58}:{old_ts}");
        let old_sig = B64_STD.encode(admin_sk.sign(old_challenge.as_bytes()).to_bytes());
        let err_act_ts = activate_event(
            State(state.clone()),
            Json(ActivateEventRequest {
                event_pda: event_pda_b58.clone(),
                organizer: admin_b58.clone(),
                timestamp: old_ts,
                signature_b64: old_sig,
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_act_ts.0, StatusCode::BAD_REQUEST);

        // activate_event rejects wrong signature for admin
        let wrong_sig = B64_STD.encode(non_admin_sk.sign(challenge.as_bytes()).to_bytes());
        let err_act_sig = activate_event(
            State(state),
            Json(ActivateEventRequest {
                event_pda: event_pda_b58,
                organizer: admin_b58,
                timestamp: now,
                signature_b64: wrong_sig,
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_act_sig.0, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_stop_event_auth_and_standby_transition() {
        let device_sk = SigningKey::from_bytes(&[5u8; 32]);
        let admin_sk = SigningKey::from_bytes(&[7u8; 32]);
        let non_admin_sk = SigningKey::from_bytes(&[8u8; 32]);
        let path = std::env::temp_dir().join(format!(
            "attend_sol_stop_test_{}.json",
            std::process::id()
        ));

        let program_id = [11u8; 32];
        let organizer_pubkey = [22u8; 32];
        let event_id = "d3p26".to_string();
        let (event_pda, _) = derive_event_pda(&program_id, &organizer_pubkey, &event_id);
        let state = Arc::new(AppState {
            rpc: SolanaRpcClient::new("http://127.0.0.1:1".to_string()),
            program_id,
            device_pubkey: device_sk.verifying_key().to_bytes(),
            admin_pubkeys: vec![organizer_pubkey, admin_sk.verifying_key().to_bytes()],
            cluster: "devnet".to_string(),
            public_base_url: None,
            active_event_path: path.clone(),
            active: RwLock::new(ActiveEventState {
                current: Some(ActiveEvent {
                    event_id,
                    organizer_pubkey,
                    event_pda,
                    count: 5,
                    last_attendee: Some("7xK9..3mP9".to_string()),
                    recent: vec![],
                }),
                tx_sigs: HashMap::new(),
                claimed_nonces: HashMap::new(),
                used_admin_sigs: HashMap::new(),
                latest_qr: None,
                admin_sessions: HashMap::new(),
                rotate_seq: 0,
            }),
        });

        let now = now_unix();
        let challenge = format!("attend-sol:stop:{now}");
        let non_admin_b58 = encode_pubkey(&non_admin_sk.verifying_key().to_bytes());
        let admin_b58 = encode_pubkey(&admin_sk.verifying_key().to_bytes());

        // Non-admin must get 403
        let err_forbid = stop_event(
            State(state.clone()),
            Json(StopEventRequest {
                organizer: non_admin_b58,
                timestamp: now,
                signature_b64: B64_STD.encode(non_admin_sk.sign(challenge.as_bytes()).to_bytes()),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_forbid.0, StatusCode::FORBIDDEN);

        // Stale timestamp must get 400
        let stale_ts = now - 120;
        let stale_challenge = format!("attend-sol:stop:{stale_ts}");
        let err_ts = stop_event(
            State(state.clone()),
            Json(StopEventRequest {
                organizer: admin_b58.clone(),
                timestamp: stale_ts,
                signature_b64: B64_STD.encode(admin_sk.sign(stale_challenge.as_bytes()).to_bytes()),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_ts.0, StatusCode::BAD_REQUEST);

        // Wrong signature must get 401
        let err_sig = stop_event(
            State(state.clone()),
            Json(StopEventRequest {
                organizer: admin_b58.clone(),
                timestamp: now,
                signature_b64: B64_STD.encode(non_admin_sk.sign(challenge.as_bytes()).to_bytes()),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_sig.0, StatusCode::UNAUTHORIZED);

        // Valid admin signature transitions to Standby and persists {"standby": true}
        let Json(ok_resp) = stop_event(
            State(state.clone()),
            Json(StopEventRequest {
                organizer: admin_b58,
                timestamp: now,
                signature_b64: B64_STD.encode(admin_sk.sign(challenge.as_bytes()).to_bytes()),
            }),
        )
        .await
        .unwrap();
        assert!(ok_resp.ok);
        assert!(ok_resp.standby);
        assert!(state.active.read().await.current.is_none());

        let Json(poll_resp) = esp_poll(State(state)).await;
        assert!(!poll_resp.active);
        assert_eq!(poll_resp.event_id, "");
        assert_eq!(poll_resp.count, 0);
        assert_eq!(poll_resp.last, "");

        assert_eq!(
            load_persisted_active_event(&path, &program_id),
            Some(LoadedActiveEvent::Standby)
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn test_end_event_auth_guards_and_tx_validation() {
        let device_sk = SigningKey::from_bytes(&[5u8; 32]);
        let admin_sk = SigningKey::from_bytes(&[7u8; 32]);
        let non_admin_sk = SigningKey::from_bytes(&[8u8; 32]);
        let state = test_state(&device_sk, admin_sk.verifying_key().to_bytes());

        let non_admin_b58 = encode_pubkey(&non_admin_sk.verifying_key().to_bytes());
        let admin_b58 = encode_pubkey(&admin_sk.verifying_key().to_bytes());
        let event_pda_b58 =
            encode_pubkey(&state.active.read().await.current.as_ref().unwrap().event_pda);

        let err_prep = prepare_end_event(
            State(state.clone()),
            Json(PrepareEndEventRequest {
                event_pda: event_pda_b58.clone(),
                organizer: non_admin_b58.clone(),
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_prep.0, StatusCode::FORBIDDEN);

        let err_end_forbid = end_event(
            State(state.clone()),
            Json(EndEventRequest {
                signed_tx_b64: B64_STD.encode([0u8; 10]),
                event_pda: event_pda_b58.clone(),
                organizer: non_admin_b58,
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_end_forbid.0, StatusCode::FORBIDDEN);

        let err_end_bad_tx = end_event(
            State(state),
            Json(EndEventRequest {
                signed_tx_b64: B64_STD.encode([1, 2, 3, 4]),
                event_pda: event_pda_b58,
                organizer: admin_b58,
            }),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err_end_bad_tx.0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_persist_and_reload_active_event() {
        let program_id = [11u8; 32];
        let organizer = [22u8; 32];
        let event_id = "sol_day2";
        let (event_pda, _) = derive_event_pda(&program_id, &organizer, event_id);
        let path = std::env::temp_dir().join(format!(
            "attend_sol_persist_test_{}.json",
            std::process::id()
        ));

        save_persisted_active_event(&path, &event_pda, event_id, &organizer).unwrap();
        let loaded = load_persisted_active_event(&path, &program_id).unwrap();
        assert_eq!(
            loaded,
            LoadedActiveEvent::Active {
                organizer_pubkey: organizer,
                event_pda,
                event_id: event_id.to_string(),
            }
        );

        // Different program_id must reject mismatched PDA
        assert!(load_persisted_active_event(&path, &[99u8; 32]).is_none());

        // Standby roundtrip
        save_persisted_standby(&path).unwrap();
        let raw_standby = std::fs::read_to_string(&path).unwrap();
        let parsed_val: serde_json::Value = serde_json::from_str(&raw_standby).unwrap();
        assert_eq!(parsed_val, serde_json::json!({ "standby": true }));
        assert_eq!(
            load_persisted_active_event(&path, &program_id),
            Some(LoadedActiveEvent::Standby)
        );

        // Backwards compatibility: older file without `standby` field defaults to active
        let legacy_json = serde_json::json!({
            "event_pda": encode_pubkey(&event_pda),
            "event_id": event_id,
            "organizer_pubkey": encode_pubkey(&organizer)
        })
        .to_string();
        std::fs::write(&path, legacy_json).unwrap();
        assert_eq!(
            load_persisted_active_event(&path, &program_id),
            Some(LoadedActiveEvent::Active {
                organizer_pubkey: organizer,
                event_pda,
                event_id: event_id.to_string(),
            })
        );

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn test_esp_report_qr_validates_device_signature_and_never_leaks_publicly() {
        let device_sk = SigningKey::from_bytes(&[5u8; 32]);
        let wrong_sk = SigningKey::from_bytes(&[9u8; 32]);
        let admin_pk = [33u8; 32];
        let state = test_state(&device_sk, admin_pk);
        let now = now_unix();

        // 1. Rejects wrong hardware signature
        let bad_msg = build_attendance_message("d3p26", now, 123456);
        let bad_sig = B64_URL.encode(wrong_sk.sign(bad_msg.as_bytes()).to_bytes());
        let err_sig = esp_report_qr(
            State(state.clone()),
            Json(EspQrReportRequest {
                e: "d3p26".into(),
                t: now,
                n: 123456,
                s: bad_sig,
            }),
        )
        .await
        .expect_err("forged device signature must fail");
        assert_eq!(err_sig.0, StatusCode::UNAUTHORIZED);

        // 2. Rejects event mismatch
        let mismatch_msg = build_attendance_message("other", now, 123456);
        let mismatch_sig = B64_URL.encode(device_sk.sign(mismatch_msg.as_bytes()).to_bytes());
        let err_ev = esp_report_qr(
            State(state.clone()),
            Json(EspQrReportRequest {
                e: "other".into(),
                t: now,
                n: 123456,
                s: mismatch_sig,
            }),
        )
        .await
        .expect_err("event mismatch must fail");
        assert_eq!(err_ev.0, StatusCode::BAD_REQUEST);

        // 3. Rejects expired QR (>15s)
        let old_ts = now - MAX_QR_CLAIM_AGE_SECS - 5;
        let old_msg = build_attendance_message("d3p26", old_ts, 123456);
        let old_sig = B64_URL.encode(device_sk.sign(old_msg.as_bytes()).to_bytes());
        let err_old = esp_report_qr(
            State(state.clone()),
            Json(EspQrReportRequest {
                e: "d3p26".into(),
                t: old_ts,
                n: 123456,
                s: old_sig,
            }),
        )
        .await
        .expect_err("expired QR report must fail");
        assert_eq!(err_old.0, StatusCode::BAD_REQUEST);

        // 4. Accepts valid hardware-signed QR
        let good_msg = build_attendance_message("d3p26", now, 777777);
        let good_sig = B64_URL.encode(device_sk.sign(good_msg.as_bytes()).to_bytes());
        let Json(ok) = esp_report_qr(
            State(state.clone()),
            Json(EspQrReportRequest {
                e: "d3p26".into(),
                t: now,
                n: 777777,
                s: good_sig.clone(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(ok["ok"], true);

        let stored = state.active.read().await.latest_qr.clone().unwrap();
        assert_eq!(stored.event_id, "d3p26");
        assert_eq!(stored.nonce, 777777);
        assert_eq!(stored.signature_b64url, good_sig);

        // 5. Public /api/esp-poll & /api/health never leak QR signature or nonce
        let Json(poll) = esp_poll(State(state.clone())).await;
        let poll_json = serde_json::to_string(&poll).unwrap();
        assert!(!poll_json.contains(&good_sig));
        assert!(!poll_json.contains("777777"));
    }

    #[tokio::test]
    async fn test_admin_auth_and_admin_qr_access_control() {
        let device_sk = SigningKey::from_bytes(&[5u8; 32]);
        let admin_sk = SigningKey::from_bytes(&[7u8; 32]);
        let non_admin_sk = SigningKey::from_bytes(&[8u8; 32]);
        let state = test_state(&device_sk, admin_sk.verifying_key().to_bytes());

        let admin_b58 = encode_pubkey(&admin_sk.verifying_key().to_bytes());
        let non_admin_b58 = encode_pubkey(&non_admin_sk.verifying_key().to_bytes());
        let now = now_unix();

        // 1. Unauthenticated /api/admin/qr MUST fail with 401
        let unauth = admin_qr(State(state.clone()), HeaderMap::new())
            .await
            .expect_err("missing bearer token must fail");
        assert_eq!(unauth.0, StatusCode::UNAUTHORIZED);

        // 2. Non-admin /api/admin/auth MUST fail with 403
        let non_admin_challenge = format!("attend-sol:admin-auth:{non_admin_b58}:{now}");
        let err_non_admin = admin_auth(
            State(state.clone()),
            Json(AdminAuthRequest {
                organizer: non_admin_b58,
                timestamp: now,
                signature_b64: B64_STD.encode(non_admin_sk.sign(non_admin_challenge.as_bytes()).to_bytes()),
            }),
        )
        .await
        .expect_err("non-admin sign-in must fail");
        assert_eq!(err_non_admin.0, StatusCode::FORBIDDEN);

        // 3. Wrong signature for admin MUST fail with 401
        let admin_challenge = format!("attend-sol:admin-auth:{admin_b58}:{now}");
        let err_bad_sig = admin_auth(
            State(state.clone()),
            Json(AdminAuthRequest {
                organizer: admin_b58.clone(),
                timestamp: now,
                signature_b64: B64_STD.encode(non_admin_sk.sign(admin_challenge.as_bytes()).to_bytes()),
            }),
        )
        .await
        .expect_err("bad signature must fail");
        assert_eq!(err_bad_sig.0, StatusCode::UNAUTHORIZED);

        // 4. Valid admin sign-in issues token; replaying same signature returns 409
        let admin_sig = B64_STD.encode(admin_sk.sign(admin_challenge.as_bytes()).to_bytes());
        let (auth_headers, Json(auth_resp)) = admin_auth(
            State(state.clone()),
            Json(AdminAuthRequest {
                organizer: admin_b58.clone(),
                timestamp: now,
                signature_b64: admin_sig.clone(),
            }),
        )
        .await
        .unwrap();
        assert!(auth_resp.ok);
        assert!(!auth_resp.token.is_empty());
        assert_eq!(auth_headers[0].1, "no-store, no-cache, must-revalidate");

        let replay = admin_auth(
            State(state.clone()),
            Json(AdminAuthRequest {
                organizer: admin_b58,
                timestamp: now,
                signature_b64: admin_sig,
            }),
        )
        .await
        .expect_err("replayed admin-auth signature must return 409");
        assert_eq!(replay.0, StatusCode::CONFLICT);

        // 5. Authenticated admin gets available=false before device pushes QR
        let mut bearer_headers = HeaderMap::new();
        bearer_headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {}", auth_resp.token).parse().unwrap(),
        );
        bearer_headers.insert(header::HOST, "demo.trycloudflare.com".parse().unwrap());
        bearer_headers.insert("x-forwarded-proto", "https".parse().unwrap());

        let (qr_headers, Json(empty_qr)) = admin_qr(State(state.clone()), bearer_headers.clone())
            .await
            .unwrap();
        assert_eq!(qr_headers[0].1, "no-store, no-cache, must-revalidate");
        assert!(empty_qr.active);
        assert!(!empty_qr.available);
        assert!(empty_qr.qr_svg.is_none());

        // 6. After ESP32 reports QR, authenticated admin receives SVG & tunnel URL
        let nonce = 9876543210u64;
        let qr_msg = build_attendance_message("d3p26", now, nonce);
        let qr_sig = B64_URL.encode(device_sk.sign(qr_msg.as_bytes()).to_bytes());
        let _ = esp_report_qr(
            State(state.clone()),
            Json(EspQrReportRequest {
                e: "d3p26".into(),
                t: now,
                n: nonce,
                s: qr_sig.clone(),
            }),
        )
        .await
        .unwrap();

        let (_, Json(live_qr)) = admin_qr(State(state.clone()), bearer_headers.clone())
            .await
            .unwrap();
        assert!(live_qr.active);
        assert!(live_qr.available);
        assert_eq!(live_qr.nonce.as_deref(), Some("9876543210"));
        let expected_url = format!(
            "https://demo.trycloudflare.com/a?e=d3p26&t={now}&n=9876543210&s={qr_sig}"
        );
        assert_eq!(live_qr.qr_url.as_deref(), Some(expected_url.as_str()));
        let svg = live_qr.qr_svg.unwrap();
        assert!(svg.starts_with("<svg ") && svg.contains("<path d=\"M"));

        // 7. Logout revokes token immediately
        let Json(logout_resp) = admin_logout(State(state.clone()), bearer_headers.clone()).await;
        assert_eq!(logout_resp["ok"], true);
        let after_logout = admin_qr(State(state), bearer_headers)
            .await
            .expect_err("revoked token must fail with 401");
        assert_eq!(after_logout.0, StatusCode::UNAUTHORIZED);
    }
}
