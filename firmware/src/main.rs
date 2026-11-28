mod crypto;
mod display;
mod net;

use anyhow::Result;
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::crypto::{random_nonce, DeviceSigner};
use crate::display::AttendanceDisplay;
use crate::net::{
    connect_wifi, ensure_wifi_connected, init_sntp_and_wait, poll_server, report_qr,
    QrReportPayload, SharedPollState,
};

const WIFI_SSID: &str = env!("ATTEND_WIFI_SSID");
const WIFI_PASS: &str = env!("ATTEND_WIFI_PASS");
const SERVER_URL: &str = env!("ATTEND_SERVER_URL");
const EVENT_ID: &str = env!("ATTEND_EVENT_ID");
const DEVICE_SEED_HEX: &str = env!("ATTEND_DEVICE_SEED_HEX");

const QR_ROTATE_SECS: u64 = 12;
const POLL_INTERVAL_SECS: u64 = 3;
const WIFI_RECONNECT_AFTER_FAILS: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DisplayMode {
    None,
    Standby,
    ActiveQr,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn is_valid_event_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

fn short_pubkey(b58: &str) -> String {
    let chars: Vec<char> = b58.chars().collect();
    if chars.len() > 10 {
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        format!("{head}..{tail}")
    } else {
        b58.to_string()
    }
}

fn main() -> Result<()> {
    esp_idf_svc::sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();

    // Run application logic on a dedicated 32 KiB stack thread so we never
    // overflow ESP-IDF's default 3.5 KiB `main` task stack.
    let handle = std::thread::Builder::new()
        .name("attend-main".into())
        .stack_size(32 * 1024)
        .spawn(|| {
            if let Err(err) = run_app() {
                log::error!("Fatal application error: {err:?}");
            }
        })?;

    let _ = handle.join();
    Ok(())
}

fn run_app() -> Result<()> {
    let signer = DeviceSigner::from_seed_hex(DEVICE_SEED_HEX)?;
    let event_id_display = if EVENT_ID.is_empty() {
        "<dynamic via /api/esp-poll>"
    } else {
        EVENT_ID
    };
    log::info!("==================================================");
    log::info!("AttendSol ESP32-S3 Proof-of-Attendance Terminal");
    log::info!("SERVER_URL          : {}", SERVER_URL);
    log::info!("EVENT_ID            : {}", event_id_display);
    log::info!("DEVICE_PUBKEY (b58) : {}", signer.pubkey_base58());
    log::info!("DEVICE_PUBKEY (hex) : {}", signer.pubkey_hex());
    log::info!("==================================================");
    if SERVER_URL.trim().to_ascii_lowercase().starts_with("http://") {
        log::warn!(
            "SERVER_URL uses unencrypted http:// ({}); use https:// outside trusted LAN development",
            SERVER_URL
        );
    }

    let peripherals = Peripherals::take()?;
    let sysloop = EspSystemEventLoop::take()?;
    let nvs = EspDefaultNvsPartition::take()?;

    // 7-pin ST7789 wiring on ESP32-S3:
    // SCL -> GPIO12, SDA -> GPIO11, RES -> GPIO10, DC -> GPIO9, BLK -> 3V3
    let mut spi_buf = [0u8; 512];
    let mut display = AttendanceDisplay::init(
        peripherals.spi2,
        peripherals.pins.gpio12,
        peripherals.pins.gpio11,
        peripherals.pins.gpio9.into(),
        peripherals.pins.gpio10.into(),
        &mut spi_buf,
    )?;

    display.show_boot_status("AttendSol", "Connecting Wi-Fi...", WIFI_SSID)?;
    let (wifi, ip) = connect_wifi(peripherals.modem, sysloop, nvs, WIFI_SSID, WIFI_PASS)?;

    display.show_boot_status("AttendSol", &format!("IP: {ip}"), "Syncing UTC time...")?;
    let _sntp = init_sntp_and_wait()?;

    let device_short = short_pubkey(&signer.pubkey_base58());
    display.show_boot_status("AttendSol", "Checking session...", "Polling server...")?;

    let initial_state = match poll_server(SERVER_URL) {
        Ok(state) => {
            log::info!(
                "Initial poll OK: active={}, event_id='{}', count={}, last='{}', rotate_seq={}",
                state.active,
                state.event_id,
                state.count,
                state.last,
                state.rotate_seq
            );
            SharedPollState {
                poll: state,
                online: true,
            }
        }
        Err(e) => {
            log::warn!("Initial poll failed (starting in Standby offline): {e}");
            SharedPollState::default()
        }
    };

    let shared_poll = Arc::new(Mutex::new(initial_state));
    let poll_target = Arc::clone(&shared_poll);
    let pending_qr: Arc<(Mutex<Option<QrReportPayload>>, Condvar)> =
        Arc::new((Mutex::new(None), Condvar::new()));
    let qr_worker = Arc::clone(&pending_qr);

    // Run HTTP polling, QR reporting, and Wi-Fi reconnect checks on a dedicated background thread
    // so TLS handshakes never stutter the 1s status bar countdown or 12s QR rotation.
    // Moving `wifi` into this long-lived thread also keeps the Wi-Fi driver alive forever.
    std::thread::Builder::new()
        .name("attend-poll".into())
        .stack_size(16 * 1024)
        .spawn(move || {
            let mut wifi = wifi;
            let mut consecutive_failures: u32 = 0;
            let mut last_poll_at = Instant::now();
            loop {
                let pending_payload = {
                    let (lock, cvar) = &*qr_worker;
                    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    if guard.is_none() {
                        let wait_for = Duration::from_secs(POLL_INTERVAL_SECS)
                            .saturating_sub(last_poll_at.elapsed());
                        if !wait_for.is_zero() {
                            let (g, _) = cvar
                                .wait_timeout(guard, wait_for)
                                .unwrap_or_else(|e| e.into_inner());
                            guard = g;
                        }
                    }
                    guard.take()
                };

                if let Some(qr_payload) = pending_payload {
                    if let Err(e) = report_qr(SERVER_URL, &qr_payload) {
                        log::warn!("QR report skipped: {e}");
                    }
                }

                if last_poll_at.elapsed() < Duration::from_secs(POLL_INTERVAL_SECS) {
                    continue;
                }
                last_poll_at = Instant::now();

                match poll_server(SERVER_URL) {
                    Ok(state) => {
                        consecutive_failures = 0;
                        if let Ok(mut guard) = poll_target.lock() {
                            if !guard.online
                                || state.active != guard.poll.active
                                || state.event_id != guard.poll.event_id
                                || state.count != guard.poll.count
                                || state.last != guard.poll.last
                                || state.rotate_seq != guard.poll.rotate_seq
                            {
                                log::info!(
                                    "Poll updated: active={}, event_id='{}', count={}, last='{}', rotate_seq={}",
                                    state.active,
                                    state.event_id,
                                    state.count,
                                    state.last,
                                    state.rotate_seq
                                );
                            }
                            guard.poll = state;
                            guard.online = true;
                        }
                    }
                    Err(e) => {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                        log::warn!("Poll server skipped (fail #{consecutive_failures}): {e}");
                        if let Ok(mut guard) = poll_target.lock() {
                            guard.online = false;
                        }
                        if consecutive_failures >= WIFI_RECONNECT_AFTER_FAILS {
                            ensure_wifi_connected(&mut wifi, WIFI_SSID);
                            consecutive_failures = 0;
                        }
                    }
                }
            }
        })?;

    let mut mode = DisplayMode::None;
    let mut current_event_id = String::new();
    let mut last_qr_at: Option<Instant> = None;
    let mut last_rotate_seq: Option<u64> = None;
    let mut last_seen_count: u64 = 0;
    let mut tick: u64 = 0;
    let base_url = SERVER_URL.trim_end_matches('/');

    loop {
        let snapshot = shared_poll
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();

        let has_valid_active_event =
            snapshot.poll.active && is_valid_event_id(&snapshot.poll.event_id);

        if !has_valid_active_event {
            if snapshot.poll.active
                && !snapshot.poll.event_id.is_empty()
                && (mode != DisplayMode::Standby || tick % 10 == 0)
            {
                log::warn!(
                    "Ignoring invalid active event_id from server: '{}'",
                    snapshot.poll.event_id
                );
            }
            if mode != DisplayMode::Standby {
                log::info!("Entering Standby display mode");
                if let Err(e) = display.draw_standby_static(&device_short) {
                    log::error!("Standby static draw error: {e:?}");
                }
                mode = DisplayMode::Standby;
                last_qr_at = None;
                current_event_id.clear();
                last_rotate_seq = None;
                last_seen_count = 0;
            }
            if let Err(e) = display.draw_standby_tick(unix_now(), snapshot.online, tick % 2 == 0) {
                log::error!("Standby tick draw error: {e:?}");
            }
        } else {
            if mode != DisplayMode::ActiveQr || current_event_id != snapshot.poll.event_id {
                log::info!(
                    "Activating QR mode for event: '{}' -> '{}'",
                    current_event_id,
                    snapshot.poll.event_id
                );
                mode = DisplayMode::ActiveQr;
                current_event_id = snapshot.poll.event_id.clone();
                last_rotate_seq = Some(snapshot.poll.rotate_seq);
                last_seen_count = snapshot.poll.count;
                last_qr_at = None;
            } else if last_rotate_seq.is_some_and(|seq| seq != snapshot.poll.rotate_seq)
                || snapshot.poll.count > last_seen_count
            {
                log::info!(
                    "Check-in confirmed (rotate_seq={}) — rotating single-use QR immediately",
                    snapshot.poll.rotate_seq
                );
                last_rotate_seq = Some(snapshot.poll.rotate_seq);
                last_seen_count = snapshot.poll.count;
                last_qr_at = None;
            }

            let should_rotate = last_qr_at
                .map(|t| t.elapsed() >= Duration::from_secs(QR_ROTATE_SECS))
                .unwrap_or(true);

            if should_rotate {
                let ts = unix_now();
                let nonce = random_nonce();
                let sig_b64url = signer.sign_attendance_b64url(&current_event_id, ts, nonce);
                let url =
                    format!("{base_url}/a?e={current_event_id}&t={ts}&n={nonce}&s={sig_b64url}");

                log::info!("Rotating QR (len={}): {}", url.len(), url);
                if let Err(e) = display.draw_qr(&url) {
                    log::error!("Failed to draw QR: {e:?}");
                }
                {
                    let (lock, cvar) = &*pending_qr;
                    if let Ok(mut guard) = lock.lock() {
                        *guard = Some(QrReportPayload {
                            e: current_event_id.clone(),
                            t: ts,
                            n: nonce,
                            s: sig_b64url,
                        });
                        cvar.notify_one();
                    }
                }
                last_qr_at = Some(Instant::now());
            }

            let elapsed = last_qr_at.map(|t| t.elapsed().as_secs()).unwrap_or(0);
            let secs_left = QR_ROTATE_SECS.saturating_sub(elapsed);
            if let Err(e) = display.draw_status_bar(
                &current_event_id,
                secs_left,
                snapshot.poll.count,
                &snapshot.poll.last,
            ) {
                log::error!("Status bar draw error: {e:?}");
            }
        }

        tick = tick.wrapping_add(1);
        std::thread::sleep(Duration::from_secs(1));
    }
}
