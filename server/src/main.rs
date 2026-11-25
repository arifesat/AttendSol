use attend_sol_server::routes::{
    self, attendee_entries_from_chain, load_persisted_active_event, parse_admin_pubkeys,
    resolve_active_event_path, ActiveEvent, ActiveEventState, AppState, LoadedActiveEvent,
};
use attend_sol_server::solana::{decode_pubkey, derive_event_pda, encode_pubkey, SolanaRpcClient};
use axum::routing::{get, post};
use axum::Router;
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::{Any, CorsLayer};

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
    let program_id_str = env_or("PROGRAM_ID", "11111111111111111111111111111111");
    let organizer_str = env_or("ORGANIZER_PUBKEY", "11111111111111111111111111111111");
    let admin_pubkeys_str = env::var("ADMIN_PUBKEYS").unwrap_or_default();
    let device_str = env_or("DEVICE_PUBKEY", "11111111111111111111111111111111");
    let env_event_id = env_or("EVENT_ID", "d3p26");
    let cluster = env_or("SOLANA_CLUSTER", "devnet");
    let host = env_or("HOST", "0.0.0.0");
    let port: u16 = env_or("PORT", "3000")
        .parse()
        .expect("PORT must be a valid u16");

    let program_id = decode_pubkey(&program_id_str).expect("invalid PROGRAM_ID");
    let env_organizer_pubkey = decode_pubkey(&organizer_str).expect("invalid ORGANIZER_PUBKEY");
    let device_pubkey = decode_pubkey(&device_str).expect("invalid DEVICE_PUBKEY");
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
        active_event_path,
        active: RwLock::new(ActiveEventState {
            current: initial_current,
            tx_sigs,
            claimed_nonces: HashMap::new(),
            rotate_seq: 0,
        }),
    });

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let app = Router::new()
        .route("/", get(routes::index_page))
        .route("/a", get(routes::attend_page))
        .route("/attend", get(routes::attend_page))
        .route("/api/health", get(routes::health))
        .route("/api/info", get(routes::info))
        .route("/api/esp-poll", get(routes::esp_poll))
        .route("/api/prepare", post(routes::prepare_attendance))
        .route("/api/submit", post(routes::submit_attendance))
        .route("/api/events", get(routes::list_events))
        .route("/api/events/{event_pda}/attendees", get(routes::event_attendees))
        .route("/api/events/prepare", post(routes::prepare_event))
        .route("/api/events/create", post(routes::create_event))
        .route("/api/events/activate", post(routes::activate_event))
        .route("/api/events/end/prepare", post(routes::prepare_end_event))
        .route("/api/events/end", post(routes::end_event))
        .route("/api/events/stop", post(routes::stop_event))
        .layer(cors)
        .with_state(state);

    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .expect("invalid HOST:PORT bind address");

    tracing::info!(
        listen = %addr,
        rpc = %rpc_url,
        event_id = %startup_event_id,
        event_pda = %startup_event_pda,
        device_pubkey = %encode_pubkey(&device_pubkey),
        "AttendSol server started"
    );

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app)
        .await
        .expect("axum server error");
}
