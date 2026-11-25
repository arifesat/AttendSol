# AttendSol — Hardware-Signed Proof of Physical Attendance on Solana

**AttendSol** is a **100% end-to-end Rust** Proof-of-Physical-Attendance system spanning Solana on-chain smart contracts (**Anchor**), a high-performance web & relay backend (**axum**), and physical embedded hardware (**ESP32-S3** running **`esp-idf-svc`** + a 7-pin **240×240 ST7789** TFT display).

It cryptographically proves physical presence at an event, classroom, or meetup without centralized trust, static QR photo spoofing, or real-money fees (runs 100% free on **Solana Devnet**).

Built for the **Dev3pack Global Hackathon (27–29 Nov 2026)**.

---

## Live Solana Devnet Deployment

| Artifact | Value / Proof Link |
| :--- | :--- |
| **Network** | Solana Devnet |
| **Anchor Program ID** | [`9DSZQZrQx1BgypkQk6sdDtJzCgdjwpxr8PVzZMePwWv7`](https://explorer.solana.com/address/9DSZQZrQx1BgypkQk6sdDtJzCgdjwpxr8PVzZMePwWv7?cluster=devnet) |
| **Event Initialization (`d3p26`)** | [`4AYPE24Y...tHm1ipV`](https://explorer.solana.com/tx/4AYPE24YjmJD6FnECnG8x9Jb9dvoUsprgvMxRy91Wa6zPg38DX7xbP4F644P5jFF8kcRG4yow4VcDRSoZtHm1ipV?cluster=devnet) |
| **Live Hardware-Signed Check-In** | [`44Xkx8Et...7Q2cdnsj`](https://explorer.solana.com/tx/44Xkx8EtMPcPRNh8PHbe1aZUszLs4mjUtteRSC7U2n5eUn28r5wUqgeF7Vh9ZBQbWPikQ9mrhfSvrbwr7Q2cdnsj?cluster=devnet) |

---

## Architecture

```text
┌─────────────────────────────┐         ┌───────────────────────────────────┐
│  ESP32-S3 (Rust Firmware)   │  Wi-Fi  │  Rust Server (axum + Vanilla JS)  │
│  + 7-pin 240x240 ST7789 TFT │◄───────►│  /   Organizer Console App        │
│                             │  3s poll│  /a  Mobile Check-In (15s claim)  │
│  Active: 12s + burn-on-scan │         │  Single-use nonce lock (-5..=15s) │
│   1. Hardware TRNG nonce    │         │  /api/prepare, /api/submit        │
│   2. Ed25519 sign payload   │         │  /api/events/*, /api/esp-poll     │
│   3. Air-gapped physical QR │         └─────────────────┬─────────────────┘
│  Idle: Solana Standby HUD   │                           │ Devnet JSON-RPC
└──────────────┬──────────────┘                           ▼
               │ Phone Camera           ┌───────────────────────────────────┐
               ▼                        │    Solana Devnet (Anchor Rust)    │
┌─────────────────────────────┐         │  - EventAccount PDA (per event)   │
│  Attendee Phone + Wallet    │────────►│  - Native Ed25519Program verify   │
│  (Phantom / Solflare)       │  Sign   │  - Clock window (-5..=45s)        │
└─────────────────────────────┘         │  - Unique AttendanceRecord PDA    │
                                        └───────────────────────────────────┘
```

### Why Solana + Physical Hardware?
- **Unforgeable, single-use physical proof:** Every **12 seconds** — or **immediately upon a confirmed check-in** via `rotate_seq` instant burn-on-scan — the ESP32-S3 generates a fresh hardware-TRNG `nonce` + SNTP UTC timestamp and signs `"{event_id}:{timestamp}:{nonce}"` with its on-device Ed25519 key before rendering a dynamic QR code on the physical 240×240 ST7789 screen (air-gapped from the web console).
- **Anti-relay single-use lock & decoupled windows:** The server enforces a tight **15s scan claim window** (`-5..=15s`) and locks each single-use nonce exclusively to the first scanning wallet (`409 Conflict` if a forwarded QR photo is scanned by another wallet). Once claimed, `/a` freezes the countdown (`Claimed (Single-Use)`) so the attendee has the full **45s on-chain Anchor `Clock` window** (`-5..=45s`) to approve in Phantom/Solflare, after which the nonce is permanently burned and `rotate_seq` forces immediate screen rotation.
- **Trustless on-chain verification:** Solana's native `ed25519_program` precompile verifies the ESP32-S3's signature inside the attendee's check-in transaction. The `attend_sol` Anchor program inspects the `Instructions` sysvar (enforcing `u16::MAX` inline offsets), validates the `-5..=45s` freshness window against cluster `Clock`, and creates a unique `AttendanceRecord` PDA seeded by `(event, attendee)`.

---

## Feature Highlights

- **Anti-Relay Single-Use Nonce Lock & Instant Burn-on-Scan:** Combines **12s QR rotation**, **instant burn-on-scan rotation** (`rotate_seq` in `/api/esp-poll`), a tight **15s scan claim window** decoupled from the **45s on-chain Anchor clock window**, and exclusive **single-use nonce locking** (`409 Conflict` against forwarded QR photos).
- **Air-Gapped Physical Display Security (`#hardware`):** Web QR mirroring is intentionally removed from the console — `#hardware` surfaces live device telemetry, hardware identity, and UTC reference while signed QR codes appear exclusively on the physical ESP32-S3 ST7789 display.
- **Multi-View Organizer Console App (`/`):** Full single-page web application with four dedicated views — **Live Session**, **Events & History**, **Hardware Terminal**, and **Proof Verifier** — backed by live on-chain Solana Devnet state.
- **One-Click Wallet Copy & CSV Export:** Instantly copy attendee wallet addresses or export verified on-chain attendance rosters to CSV for any active or historical event.
- **Dynamic Multi-Event Lifecycle:** Create new on-chain events (`initialize_event`), switch the active event, close events permanently on-chain (`set_event_active(false)`), or put the terminal into Standby mode directly from the organizer console using Phantom/Solflare wallet signatures.
- **Zero-Reflash ~3s ESP32-S3 Sync & Standby HUD:** The ESP32-S3 polls `GET /api/esp-poll` every 3 seconds to switch events, update its live attendee counter/badge, trigger instant QR rotation on `rotate_seq` bumps, and transition cleanly to a Solana-themed 240×240 ST7789 Standby HUD when no event is active.

---

## Security Model

| Attack Vector | On-Chain & Server Defense |
| :--- | :--- |
| **Static QR photo sharing / live relay** | ESP32-S3 rotates a hardware-TRNG `nonce` every **12s** and **burns/rotates immediately** upon check-in (`rotate_seq`). The server enforces a tight **15s scan claim window** (`-5..=15s`) and **single-use nonce locking** (`409 Conflict` if a forwarded QR photo is scanned by another wallet), decoupled from the **45s on-chain Anchor `Clock` window** (`-5..=45s`) so legitimate wallet approval is never cut short. |
| **Remote web scraping / QR mirroring** | **Air-gapped Physical Display Security** in `#hardware`: web QR mirroring is intentionally disabled; Ed25519 private keys never leave the ESP32-S3 and signed QR payloads are displayed only on the physical 240×240 ST7789 screen. |
| **Forged QR / spoofed device signature** | On-chain `record_attendance` inspects the preceding native **`Ed25519SigVerify`** (`ed25519_program`) instruction via the `Instructions` sysvar with strict **`u16::MAX` inline offset checks** and verifies exact `device_pubkey` + message bytes. |
| **Duplicate check-in by same wallet** | `AttendanceRecord` uses a deterministic PDA seeded by `[b"attendance", event, attendee]` with Anchor `init`, so any repeat check-in fails atomically on-chain. |
| **Fake or arbitrary tx submission** | `POST /api/submit` (and admin tx relay routes) runs a strict **legacy transaction validator** checking `program_id`, 8-byte Anchor instruction discriminator, and active `event_pda` (plus expected organizer/event arguments) before broadcasting to RPC. |
| **Unauthorized event switching or ending** | Event management routes enforce an **`ADMIN_PUBKEYS`** allowlist and verify Ed25519 wallet signatures over timestamped challenges (`attend-sol:activate:{pda}:{ts}` / `attend-sol:stop:{ts}`, ±60s skew); on-chain `set_event_active` additionally enforces `has_one = organizer` with `Signer`. |

---

## Monorepo Layout

| Directory | Stack | Responsibility |
| :--- | :--- | :--- |
| `program/` | Rust + Anchor (`attend_sol`) | `EventAccount` & `AttendanceRecord` PDAs, `initialize_event`, `set_event_active`, `record_attendance` with `Ed25519Program` sysvar verification, LiteSVM integration tests |
| `server/` | Rust + `axum` + Vanilla JS | Multi-view Organizer Console (`/`), mobile check-in UI (`/a`), 15s scan claim window & single-use nonce lock (`409 Conflict`), strict tx validator & Devnet relay, multi-event & Standby persistence (`.active_event.json`), `init_event` CLI |
| `firmware/` | Rust + `esp-idf-svc` + `mipidsi` | ESP32-S3 Wi-Fi STA, SNTP UTC clock, on-device Ed25519 signing, 7-pin ST7789 240×240 12s + instant burn-on-scan QR & Standby HUD, 3s `/api/esp-poll` sync |

### Key Server Routes

| Method & Path | Purpose |
| :--- | :--- |
| `GET /`, `GET /a` (or `/attend`) | Multi-view Organizer Console App & Mobile Attendee Check-In UI |
| `GET /api/health`, `GET /api/info` | Server health and current active/Standby event state + Devnet attendees |
| `GET /api/esp-poll` | Compact JSON polled every ~3s by ESP32-S3 (`active`, `event_id`, `count`, `last`, `rotate_seq`) |
| `POST /api/prepare`, `POST /api/submit` | Verify hardware QR signature, enforce 15s claim window & single-use nonce lock (`409 Conflict`), build/validate/relay tx, burn nonce & bump `rotate_seq` |
| `GET /api/events`, `GET /api/events/{event_pda}/attendees` | List all on-chain events bound to this device & fetch historical attendance records |
| `POST /api/events/prepare`, `POST /api/events/create` | Build, validate, and broadcast `initialize_event` for authorized admins |
| `POST /api/events/activate`, `POST /api/events/stop` | Wallet-signed active event switching & terminal Standby transition |
| `POST /api/events/end/prepare`, `POST /api/events/end` | Build, validate, and broadcast on-chain `set_event_active(false)` |

---

## Hardware Wiring (ESP32-S3 + 7-pin CS-less ST7789 240×240)

> **Warning:** Power the ST7789 display with **3.3V (`3V3`) only**. Connecting `VCC` to 5V will damage the display.

| ST7789 Pin | ESP32-S3 Pin | Function |
| :--- | :--- | :--- |
| `GND` | `GND` | Common Ground |
| `VCC` | `3V3` | 3.3V Power |
| `SCL` | `GPIO 12` | SPI2 SCLK (SPI Mode 3) |
| `SDA` | `GPIO 11` | SPI2 MOSI |
| `RES` | `GPIO 10` | Hardware Reset |
| `DC` | `GPIO 9` | Data / Command |
| `BLK` | `3V3` | Backlight always on |

---

## Quick Start & Verification

### 1. Anchor Program — Build, Test & Deploy (WSL2 / Linux)

The Anchor program test suite runs directly against **LiteSVM** with **`agave-precompiles`** (`litesvm` `precompiles` feature, `skip_local_validator = true`) for fast, deterministic verification of the native `ed25519_program` precompile and `Clock` window checks:

```bash
cd program
anchor keys sync
anchor build
anchor test
```

To deploy to Solana Devnet (free):

```bash
solana config set --url devnet
solana-keygen new --no-bip39-passphrase -o ~/.config/solana/id.json   # if needed
solana airdrop 2

cd program
anchor deploy --provider.cluster devnet
```

### 2. Rust `axum` Server — Lint, Test & Run

1. Copy `server/.env.example` to `server/.env` and set `PROGRAM_ID`, `ORGANIZER_PUBKEY`, `ADMIN_PUBKEYS`, `DEVICE_PUBKEY`, and `EVENT_ID`.
2. Run strict lints and the **server unit & route test suite**:

```powershell
cd server
cargo clippy --all-targets -- -D warnings && cargo test --all-targets
```

3. Start the production server:

```powershell
cargo run --release
```

*(Optional CLI helper to register an initial event from a keypair file)*:

```powershell
cargo run --bin init_event -- <path-to-organizer-keypair.json>
```

### 3. HTTPS Tunnel for Mobile Wallets (Phantom / Solflare)

Expose `http://localhost:3000` over HTTPS using Cloudflare Quick Tunnel (forcing HTTP/2 + IPv4 for reliable mobile connectivity):

```powershell
cloudflared tunnel --protocol http2 --edge-ip-version 4 --url http://localhost:3000
```

Set the resulting `https://<random>.trycloudflare.com` URL as `server_url` in `firmware/cfg.toml` before flashing.

### 4. ESP32-S3 Firmware — Configure & Flash (Windows)

1. Generate a fresh 32-byte Ed25519 device seed locally (never commit `firmware/cfg.toml`):
   ```powershell
   python -c "import secrets; print(secrets.token_hex(32))"
   ```
2. Copy `firmware/cfg.toml.example` to `firmware/cfg.toml` and fill in your local Wi-Fi credentials, `server_url`, `event_id`, and `device_seed_hex`.
3. Load the Espressif Rust toolchain and build/flash. **Windows note:** set a short `CARGO_TARGET_DIR="D:\t"` so ESP-IDF CMake builds stay under Windows' 260-character path limit:
   ```powershell
   . $HOME\export-esp.ps1
   $env:CARGO_TARGET_DIR = "D:\t"
   cd firmware
   cargo build --release
   espflash flash --monitor D:\t\xtensa-esp32s3-espidf\release\attend-sol-firmware
   ```
4. Copy the **`DEVICE_PUBKEY (b58)`** printed on the serial monitor into `server/.env`.

---

## 3-Minute Demo Flow

1. **Standby HUD & Dynamic Event Creation:** Power on the ESP32-S3 to display the Solana-themed 240×240 **Standby HUD** (or an active session). In the Organizer Console (`/`), connect an authorized admin wallet and create or activate an event — within ~3 seconds, the ESP32-S3 switches events and starts rotating **12-second single-use signed QR codes** directly on the air-gapped physical display without reflashing.
2. **Phone Camera Scan (`/a`):** Scan the physical ST7789 screen with a phone camera → `/a` opens showing the verified event ID, nonce, hardware signature badge, and live **15s scan claim window** countdown.
3. **Single-Use Lock & Wallet Approval (Phantom / Solflare Devnet):** Tap Check In to lock the single-use nonce to your wallet (`Claimed (Single-Use)` pill freezes expiry while you approve within the **45s on-chain clock window**; any forwarded photo scanned by another wallet is immediately blocked with `409 Conflict`).
4. **Live On-Chain Confirmation & Instant Burn-on-Scan:** Within ~3 seconds, the server burns the nonce and increments `rotate_seq`, the ST7789 display updates to `OK: <wallet>` and rotates immediately to a fresh QR code, the **Live Session** and **Events & History** views update with Solana Explorer proof links and one-click CSV export, and the **Proof Verifier** confirms any wallet's attendance PDA on Devnet.

---

## Production Roadmap (Mainnet Path)

- **Gasless Fee-Payer Sponsorship:** Add an organizer-funded relayer / fee-payer sponsorship flow so attendees can prove physical attendance with zero SOL balance in their wallets.
- **Solana State Compression & Merkle Root Batching:** Migrate high-volume check-ins from per-attendee PDAs to compressed accounts / Merkle root batching for ultra-low rent at multi-thousand-person conferences.
- **Hardware Secure-Element Key Storage:** Move the device Ed25519 private key out of flash config into tamper-resistant hardware storage (ESP32 eFuse / ATECC608 secure element) for hardened key custody.
