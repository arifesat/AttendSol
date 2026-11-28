use anyhow::{anyhow, Result};
use embedded_svc::http::client::Client as HttpClient;
use embedded_svc::io::Write;
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::modem::Modem;
use esp_idf_svc::http::client::{Configuration as HttpConfig, EspHttpConnection};
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sntp::{EspSntp, SyncStatus};
use esp_idf_svc::wifi::{AuthMethod, BlockingWifi, ClientConfiguration, Configuration, EspWifi};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct QrReportPayload {
    pub e: String,
    pub t: i64,
    pub n: u64,
    pub s: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PollState {
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub last: String,
    #[serde(default)]
    pub rotate_seq: u64,
}

impl Default for PollState {
    fn default() -> Self {
        Self {
            active: false,
            event_id: String::new(),
            count: 0,
            last: String::new(),
            rotate_seq: 0,
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct SharedPollState {
    pub poll: PollState,
    pub online: bool,
}

pub fn connect_wifi<'a>(
    modem: Modem,
    sysloop: EspSystemEventLoop,
    nvs: EspDefaultNvsPartition,
    ssid: &str,
    pass: &str,
) -> Result<(BlockingWifi<EspWifi<'a>>, String)> {
    let mut wifi = BlockingWifi::wrap(EspWifi::new(modem, sysloop.clone(), Some(nvs))?, sysloop)?;

    let auth_method = if pass.is_empty() {
        AuthMethod::None
    } else {
        AuthMethod::WPA2Personal
    };

    wifi.set_configuration(&Configuration::Client(ClientConfiguration {
        ssid: ssid.try_into().map_err(|_| anyhow!("Wi-Fi SSID too long"))?,
        password: pass
            .try_into()
            .map_err(|_| anyhow!("Wi-Fi password too long"))?,
        auth_method,
        ..Default::default()
    }))?;

    wifi.start()?;

    let mut attempt = 0u32;
    loop {
        attempt += 1;
        log::info!("Connecting to Wi-Fi SSID '{ssid}' (attempt {attempt})...");
        match wifi.connect() {
            Ok(()) => match wifi.wait_netif_up() {
                Ok(()) => break,
                Err(e) => {
                    log::warn!("wait_netif_up failed (attempt {attempt}): {e:?}");
                }
            },
            Err(e) => {
                log::warn!("Wi-Fi connect failed (attempt {attempt}): {e:?}");
                if attempt == 1 || attempt % 3 == 0 {
                    if let Ok(aps) = wifi.scan() {
                        let names: Vec<String> = aps
                            .iter()
                            .take(8)
                            .map(|ap| format!("{}({}dBm)", ap.ssid, ap.signal_strength))
                            .collect();
                        log::info!("Visible 2.4GHz APs: [{}]", names.join(", "));
                    }
                }
            }
        }
        let _ = wifi.disconnect();
        std::thread::sleep(Duration::from_secs(3));
    }

    let ip_info = wifi.wifi().sta_netif().get_ip_info()?;
    let ip_str = ip_info.ip.to_string();
    log::info!("Wi-Fi connected! IP: {ip_str}");

    Ok((wifi, ip_str))
}

/// Check Wi-Fi link status and attempt a clean reconnect if disconnected.
/// Non-fatal on failure so offline QR generation continues uninterrupted.
pub fn ensure_wifi_connected(wifi: &mut BlockingWifi<EspWifi<'_>>, ssid: &str) {
    if wifi.is_connected().unwrap_or(false) {
        return;
    }

    log::warn!("Wi-Fi disconnected; attempting reconnect to '{ssid}'...");
    let _ = wifi.disconnect();
    match wifi.connect() {
        Ok(()) => match wifi.wait_netif_up() {
            Ok(()) => match wifi.wifi().sta_netif().get_ip_info() {
                Ok(ip_info) => log::info!("Wi-Fi reconnected! IP: {}", ip_info.ip),
                Err(e) => log::info!("Wi-Fi reconnected (IP lookup failed: {e:?})"),
            },
            Err(e) => {
                log::warn!("Wi-Fi reconnect wait_netif_up failed: {e:?}");
            }
        },
        Err(e) => {
            log::warn!("Wi-Fi reconnect failed: {e:?}");
        }
    }
}

/// Start SNTP and block until UTC system clock is synchronized.
/// Keep the returned `EspSntp` alive for the lifetime of the program.
pub fn init_sntp_and_wait() -> Result<EspSntp<'static>> {
    let sntp = EspSntp::new_default()?;
    log::info!("Waiting for SNTP UTC time sync...");

    for attempt in 0..60 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if sntp.get_sync_status() == SyncStatus::Completed || now > 1_700_000_000 {
            log::info!("SNTP synchronized! Unix timestamp: {now}");
            return Ok(sntp);
        }
        if attempt % 5 == 0 {
            log::info!("Still syncing SNTP (attempt {attempt})...");
        }
        std::thread::sleep(Duration::from_millis(500));
    }

    Err(anyhow!("SNTP synchronization timed out"))
}

/// Poll `GET <server_url>/api/esp-poll` with a short timeout so QR rotation is never stalled.
pub fn poll_server(server_url: &str) -> Result<PollState> {
    let base = server_url.trim_end_matches('/');
    let url = format!("{base}/api/esp-poll");

    let http_cfg = HttpConfig {
        timeout: Some(Duration::from_secs(5)),
        crt_bundle_attach: Some(esp_idf_svc::sys::esp_crt_bundle_attach),
        ..Default::default()
    };
    let conn = EspHttpConnection::new(&http_cfg)?;
    let mut client = HttpClient::wrap(conn);

    let req = client.get(&url)?;
    let mut resp = req.submit()?;
    let status = resp.status();
    if status != 200 {
        return Err(anyhow!("esp-poll returned HTTP {status}"));
    }

    let mut buf = [0u8; 512];
    let mut body = Vec::new();
    loop {
        let n = resp.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if body.len().saturating_add(n) > 2048 {
            return Err(anyhow!("esp-poll response exceeded 2048 bytes"));
        }
        body.extend_from_slice(&buf[..n]);
    }

    let parsed: PollState = serde_json::from_slice(&body)?;
    Ok(parsed)
}

/// Push the hardware-signed QR payload (`{ e, t, n, s }`) to `POST <server_url>/api/esp-qr`
/// so authenticated admins can mirror it on the console while the private key stays on-device.
pub fn report_qr(server_url: &str, payload: &QrReportPayload) -> Result<()> {
    let base = server_url.trim_end_matches('/');
    let url = format!("{base}/api/esp-qr");
    let body = serde_json::to_vec(payload)?;
    let content_len = body.len().to_string();

    let http_cfg = HttpConfig {
        timeout: Some(Duration::from_secs(5)),
        crt_bundle_attach: Some(esp_idf_svc::sys::esp_crt_bundle_attach),
        ..Default::default()
    };
    let conn = EspHttpConnection::new(&http_cfg)?;
    let mut client = HttpClient::wrap(conn);

    let headers = [
        ("content-type", "application/json"),
        ("content-length", content_len.as_str()),
    ];
    let mut req = client.post(&url, &headers)?;
    req.write_all(&body)?;
    req.flush()?;

    let mut resp = req.submit()?;
    let status = resp.status();
    let mut drain = [0u8; 256];
    while resp.read(&mut drain).unwrap_or(0) > 0 {}

    if status != 200 {
        return Err(anyhow!("esp-qr returned HTTP {status}"));
    }
    Ok(())
}
