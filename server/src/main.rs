use attend_sol_server::http::{
    build_app_router, build_cors_layer, validate_required_pubkey_env, RateLimiter,
    DEFAULT_RATE_LIMIT_MAX_REQUESTS, DEFAULT_RATE_LIMIT_WINDOW,
};
use attend_sol_server::routes::{
    attendee_entries_from_chain, load_persisted_active_event, parse_admin_pubkeys,
    resolve_active_event_path, ActiveEvent, ActiveEventState, AppState, LoadedActiveEvent,
};
use attend_sol_server::solana::{decode_pubkey, derive_event_pda, encode_pubkey, SolanaRpcClient};
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;

fn env_or(key: &str, default: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| default.to_string())
}

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "attend_sol_server=info,tower_http=info".into()),
        )
        .init();

    let rpc_url = env_or("SOLANA_RPC_URL", "https://api.devnet.solana.com");
    let program_id =
        validate_required_pubkey_env("PROGRAM_ID", env::var("PROGRAM_ID").ok().as_deref())
            .expect("invalid PROGRAM_ID configuration");
    let device_pubkey =
        validate_required_pubkey_env("DEVICE_PUBKEY", env::var("DEVICE_PUBKEY").ok().as_deref())
            .expect("invalid DEVICE_PUBKEY configuration");

    let organizer_str = env_or("ORGANIZER_PUBKEY", "11111111111111111111111111111111");
    let admin_pubkeys_str = env::var("ADMIN_PUBKEYS").unwrap_or_default();
    let env_event_id = env_or("EVENT_ID", "d3p26");
    let cluster = env_or("SOLANA_CLUSTER", "devnet");
    let public_base_url = env::var("PUBLIC_BASE_URL")
        .ok()
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty());
    let host = env_or("HOST", "0.0.0.0");
    let port: u16 = env_or("PORT", "3000")
        .parse()
        .expect("PORT must be a valid u16");

    let allowed_origins = env::var("ALLOWED_ORIGINS").ok();
    let cors = build_cors_layer(allowed_origins.as_deref()).expect("invalid ALLOWED_ORIGINS");

    let rate_limit_per_min: usize = env::var("RATE_LIMIT_PER_MIN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(|v| {
            v.trim()
                .parse::<usize>()
                .expect("RATE_LIMIT_PER_MIN must be a positive integer")
        })
        .unwrap_or(DEFAULT_RATE_LIMIT_MAX_REQUESTS);
    let rate_limiter = RateLimiter::new(rate_limit_per_min, DEFAULT_RATE_LIMIT_WINDOW);

    let env_organizer_pubkey = decode_pubkey(&organizer_str).expect("invalid ORGANIZER_PUBKEY");
    let admin_pubkeys =
        parse_admin_pubkeys(&admin_pubkeys_str, env_organizer_pubkey).expect("invalid ADMIN_PUBKEYS");

    let active_event_path = resolve_active_event_path();
    let candidate = match load_persisted_active_event(&active_event_path, &program_id) {
        Some(LoadedActiveEvent::Standby) => {
            tracing::info!(
                path = %active_event_path.display(),
                "Loaded persisted Standby mode (no active event)"
            );
            None
        }
        Some(LoadedActiveEvent::Active {
            organizer_pubkey,
            event_pda,
            event_id,
        }) => {
            tracing::info!(
                path = %active_event_path.display(),
                event_id = %event_id,
                event_pda = %encode_pubkey(&event_pda),
                "Loaded persisted active event"
            );
            Some((organizer_pubkey, event_pda, event_id))
        }
        None => {
            let (pda, _bump) = derive_event_pda(&program_id, &env_organizer_pubkey, &env_event_id);
            Some((env_organizer_pubkey, pda, env_event_id))
        }
    };

    let rpc = SolanaRpcClient::new(rpc_url.clone());
    let tx_sigs = HashMap::new();

    let initial_current = if let Some((organizer_pubkey, event_pda, event_id)) = candidate {
        let on_chain_status = match rpc.fetch_event_account(&program_id, &event_pda).await {
            Ok(Some(ev)) if !ev.is_active => {
                tracing::warn!(
                    event_id = %ev.event_id,
                    event_pda = %encode_pubkey(&event_pda),
                    "On-chain EventAccount is closed (is_active = false); starting in Standby mode"
                );
                None
            }
            Ok(Some(ev)) => {
                tracing::info!(
                    count = ev.attendee_count,
                    "Loaded existing on-chain EventAccount"
                );
                Some(ev.attendee_count)
            }
            Ok(None) => {
                tracing::warn!(
                    event_pda = %encode_pubkey(&event_pda),
                    "EventAccount not found on RPC yet (initialize_event needed before check-ins)"
                );
                Some(0)
            }
            Err(e) => {
                tracing::warn!(error = %e, "Could not fetch initial on-chain EventAccount");
                Some(0)
            }
        };

        if let Some(initial_chain_count) = on_chain_status {
            let initial_recent = match rpc.fetch_event_attendees(&program_id, &event_pda).await {
                Ok(records) => {
                    let entries = attendee_entries_from_chain(&records, &tx_sigs, &cluster);
                    tracing::info!(
                        attendees = entries.len(),
                        "Loaded existing on-chain attendance records"
                    );
                    entries
                }
                Err(e) => {
                    tracing::warn!(error = %e, "Could not fetch initial on-chain attendance records");
                    Vec::new()
                }
            };

            let initial_count = initial_chain_count.max(initial_recent.len() as u64);
            let initial_last = initial_recent.first().map(|a| a.attendee_short.clone());

            Some(ActiveEvent {
                event_id,
                organizer_pubkey,
                event_pda,
                count: initial_count,
                last_attendee: initial_last,
                recent: initial_recent,
            })
        } else {
            None
        }
    } else {
        None
    };

    let startup_event_id = initial_current
        .as_ref()
        .map(|ev| ev.event_id.clone())
        .unwrap_or_else(|| "<standby>".to_string());
    let startup_event_pda = initial_current
        .as_ref()
        .map(|ev| encode_pubkey(&ev.event_pda))
        .unwrap_or_else(|| "<none>".to_string());

    let state = Arc::new(AppState {
        rpc,
        program_id,
        device_pubkey,
        admin_pubkeys,
        cluster,
        public_base_url,
        active_event_path,
        active: RwLock::new(ActiveEventState {
            current: initial_current,
            tx_sigs,
            claimed_nonces: HashMap::new(),
            used_admin_sigs: HashMap::new(),
            latest_qr: None,
            admin_sessions: HashMap::new(),
            rotate_seq: 0,
        }),
    });

    let app = build_app_router(state, cors, rate_limiter);

    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("invalid HOST:PORT bind address");

    tracing::info!(
        listen = %addr,
        rpc = %rpc_url,
        event_id = %startup_event_id,
        event_pda = %startup_event_pda,
        device_pubkey = %encode_pubkey(&device_pubkey),
        rate_limit_per_min = rate_limit_per_min,
        "AttendSol server started"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("axum server error");
}
