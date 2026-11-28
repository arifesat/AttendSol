use base64::engine::general_purpose::{
    STANDARD as B64_STD, STANDARD_NO_PAD as B64_STD_NO_PAD, URL_SAFE as B64_URL_PAD,
    URL_SAFE_NO_PAD as B64_URL,
};
use base64::Engine;
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, Signer as DalekSigner, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

/// Native Solana Ed25519 signature verification program ID:
/// `Ed25519SigVerify111111111111111111111111111`
pub const ED25519_PROGRAM_ID_STR: &str = "Ed25519SigVerify111111111111111111111111111";

/// Native Solana Instructions sysvar ID:
/// `Sysvar1nstructions1111111111111111111111111`
pub const INSTRUCTIONS_SYSVAR_ID_STR: &str = "Sysvar1nstructions1111111111111111111111111";

/// Native Solana System program ID:
/// `11111111111111111111111111111111`
pub const SYSTEM_PROGRAM_ID_STR: &str = "11111111111111111111111111111111";

/// Native Solana Compute Budget program ID:
/// `ComputeBudget111111111111111111111111111111`
pub const COMPUTE_BUDGET_PROGRAM_ID_STR: &str = "ComputeBudget111111111111111111111111111111";

/// Anchor account discriminators from `program/target/idl/attend_sol.json`.
pub const EVENT_ACCOUNT_DISCRIMINATOR: [u8; 8] = [98, 136, 32, 165, 133, 231, 243, 154];
pub const ATTENDANCE_RECORD_DISCRIMINATOR: [u8; 8] = [207, 57, 71, 145, 143, 128, 238, 179];

/// Allowed timestamp drift in seconds (matches Anchor program `-5..=45`).
pub const MAX_FUTURE_SKEW_SECS: i64 = 5;
pub const MAX_QR_AGE_SECS: i64 = 45;
/// Tight server-side scan claim window (seconds) to mitigate remote QR relay attacks
/// while leaving headroom for mobile wallet approval inside the 45s on-chain Anchor window.
pub const MAX_QR_CLAIM_AGE_SECS: i64 = 15;

/// In-memory cache TTL for Devnet `getProgramAccounts` history queries (avoids HTTP 429).
pub const CACHE_TTL: Duration = Duration::from_secs(15);

/// Decoded on-chain `EventAccount`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnChainEvent {
    pub event_pda: [u8; 32],
    pub organizer: [u8; 32],
    pub device_pubkey: [u8; 32],
    pub event_id: String,
    pub attendee_count: u64,
    pub is_active: bool,
    pub bump: u8,
}

/// Decoded on-chain `AttendanceRecord`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnChainAttendance {
    pub attendance_pda: [u8; 32],
    pub event: [u8; 32],
    pub attendee: [u8; 32],
    pub checked_in_at: i64,
    pub nonce: u64,
    pub bump: u8,
}

/// Parsed compiled instruction inside a legacy Solana transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedInstruction {
    pub program_id_index: u8,
    pub accounts: Vec<u8>,
    pub data: Vec<u8>,
}

/// Parsed legacy Solana wire transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedLegacyTx {
    pub signatures: Vec<[u8; 64]>,
    pub num_required_signatures: u8,
    pub num_readonly_signed_accounts: u8,
    pub num_readonly_unsigned_accounts: u8,
    pub account_keys: Vec<[u8; 32]>,
    pub recent_blockhash: [u8; 32],
    pub instructions: Vec<ParsedInstruction>,
    pub message_bytes: Vec<u8>,
}

/// Verified details extracted from a signed `record_attendance` transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedAttendanceTx {
    pub attendee: [u8; 32],
    pub attendance_pda: [u8; 32],
    pub used_nonce_pda: [u8; 32],
    pub timestamp: i64,
    pub nonce: u64,
}

/// Decode a 32-byte public key from either base58 or 64-character hex.
pub fn decode_pubkey(input: &str) -> Result<[u8; 32], String> {
    let trimmed = input.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("invalid hex pubkey: {e}"))?;
        }
        return Ok(out);
    }

    let bytes = bs58::decode(trimmed)
        .into_vec()
        .map_err(|e| format!("invalid base58 pubkey '{trimmed}': {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "pubkey must be 32 bytes, got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Encode a 32-byte public key as base58.
pub fn encode_pubkey(bytes: &[u8; 32]) -> String {
    bs58::encode(bytes).into_string()
}

/// Format a shortened wallet address for display on the 240x240 TFT screen (`7xK9..3mP9`).
pub fn short_pubkey(pubkey_b58: &str) -> String {
    if pubkey_b58.len() <= 10 {
        return pubkey_b58.to_string();
    }
    format!(
        "{}..{}",
        &pubkey_b58[..4],
        &pubkey_b58[pubkey_b58.len() - 4..]
    )
}

/// Decode a 64-byte Ed25519 signature from standard base64 or base64url (with or without padding).
pub fn decode_signature_b64(input: &str) -> Result<[u8; 64], String> {
    let trimmed = input.trim();
    let bytes = B64_STD
        .decode(trimmed)
        .or_else(|_| B64_STD_NO_PAD.decode(trimmed))
        .or_else(|_| B64_URL.decode(trimmed))
        .or_else(|_| B64_URL_PAD.decode(trimmed))
        .map_err(|e| format!("invalid base64 signature: {e}"))?;

    if bytes.len() != 64 {
        return Err(format!(
            "signature must be 64 bytes, got {} bytes",
            bytes.len()
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Decode a 64-byte Ed25519 signature from 128-char hex, paddingless Base64url, or standard Base64.
pub fn decode_signature(input: &str) -> Result<[u8; 64], String> {
    let trimmed = input.trim();
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 64];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("invalid hex signature: {e}"))?;
        }
        return Ok(out);
    }
    decode_signature_b64(trimmed)
}

/// Canonical attendance message signed by the ESP32-S3 hardware key and verified on-chain.
pub fn build_attendance_message(event_id: &str, timestamp: i64, nonce: u64) -> String {
    format!("{event_id}:{timestamp}:{nonce}")
}

/// Verify an Ed25519 signature for an arbitrary public key and message.
pub fn verify_ed25519_signature(
    pubkey: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), String> {
    let verifying_key =
        VerifyingKey::from_bytes(pubkey).map_err(|e| format!("invalid Ed25519 pubkey: {e}"))?;
    let sig = Signature::from_bytes(signature_bytes);
    verifying_key
        .verify(message, &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

/// Verify the ESP32-S3 Ed25519 signature locally before asking the user's wallet to sign.
pub fn verify_device_signature(
    device_pubkey: &[u8; 32],
    message: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), String> {
    verify_ed25519_signature(device_pubkey, message, signature_bytes)
        .map_err(|_| "hardware Ed25519 signature verification failed".to_string())
}

/// Solana `Pubkey::find_program_address` implementation (pure Rust, matches Solana runtime).
pub fn find_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> ([u8; 32], u8) {
    for bump in (0u8..=255).rev() {
        let mut hasher = Sha256::new();
        for seed in seeds {
            hasher.update(seed);
        }
        hasher.update([bump]);
        hasher.update(program_id);
        hasher.update(b"ProgramDerivedAddress");
        let hash: [u8; 32] = hasher.finalize().into();

        // A valid PDA must NOT lie on the Ed25519 curve.
        if CompressedEdwardsY(hash).decompress().is_none() {
            return (hash, bump);
        }
    }
    panic!("unable to find viable program address bump seed");
}

pub fn derive_event_pda(
    program_id: &[u8; 32],
    organizer: &[u8; 32],
    event_id: &str,
) -> ([u8; 32], u8) {
    find_program_address(
        &[b"event", organizer.as_slice(), event_id.as_bytes()],
        program_id,
    )
}

pub fn derive_attendance_pda(
    program_id: &[u8; 32],
    event_pda: &[u8; 32],
    attendee: &[u8; 32],
) -> ([u8; 32], u8) {
    find_program_address(
        &[b"attendance", event_pda.as_slice(), attendee.as_slice()],
        program_id,
    )
}

pub fn derive_used_nonce_pda(
    program_id: &[u8; 32],
    event_pda: &[u8; 32],
    nonce: u64,
) -> ([u8; 32], u8) {
    find_program_address(
        &[b"nonce", event_pda.as_slice(), &nonce.to_le_bytes()],
        program_id,
    )
}

/// Compute Anchor 8-byte instruction discriminator: `sha256("global:<name>")[..8]`.
pub fn anchor_discriminator(instruction_name: &str) -> [u8; 8] {
    let preimage = format!("global:{instruction_name}");
    let hash = Sha256::digest(preimage.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash[..8]);
    out
}

/// Decode an on-chain `EventAccount` binary layout.
/// Layout:
/// - `[0..8]` discriminator (`EVENT_ACCOUNT_DISCRIMINATOR`)
/// - `[8..40]` organizer
/// - `[40..72]` device_pubkey
/// - `[72..76]` event_id len (u32 LE)
/// - `[76..76+len]` event_id utf8
/// - `[76+len..84+len]` attendee_count (u64 LE)
/// - `[84+len]` is_active (bool)
/// - `[85+len]` bump (u8)
pub fn decode_event_account(event_pda: [u8; 32], raw: &[u8]) -> Result<OnChainEvent, String> {
    if raw.len() < 86 {
        return Err(format!("EventAccount data too short ({} bytes)", raw.len()));
    }
    if raw[..8] != EVENT_ACCOUNT_DISCRIMINATOR {
        return Err("EventAccount discriminator mismatch".to_string());
    }

    let mut organizer = [0u8; 32];
    organizer.copy_from_slice(&raw[8..40]);
    let mut device_pubkey = [0u8; 32];
    device_pubkey.copy_from_slice(&raw[40..72]);

    let id_len = u32::from_le_bytes(raw[72..76].try_into().unwrap()) as usize;
    let id_end = 76usize
        .checked_add(id_len)
        .ok_or_else(|| "EventAccount event_id length overflow".to_string())?;
    let total_needed = id_end
        .checked_add(10)
        .ok_or_else(|| "EventAccount layout overflow".to_string())?;
    if raw.len() < total_needed {
        return Err(format!(
            "EventAccount truncated: need {total_needed} bytes, got {}",
            raw.len()
        ));
    }

    let event_id = std::str::from_utf8(&raw[76..id_end])
        .map_err(|e| format!("EventAccount invalid UTF-8 event_id: {e}"))?
        .to_string();

    let attendee_count = u64::from_le_bytes(raw[id_end..id_end + 8].try_into().unwrap());
    let is_active = match raw[id_end + 8] {
        0 => false,
        1 => true,
        other => return Err(format!("EventAccount invalid bool byte for is_active: {other}")),
    };
    let bump = raw[id_end + 9];

    Ok(OnChainEvent {
        event_pda,
        organizer,
        device_pubkey,
        event_id,
        attendee_count,
        is_active,
        bump,
    })
}

/// Decode an on-chain `AttendanceRecord` binary layout.
/// Layout:
/// - `[0..8]` discriminator (`ATTENDANCE_RECORD_DISCRIMINATOR`)
/// - `[8..40]` event
/// - `[40..72]` attendee
/// - `[72..80]` checked_in_at (i64 LE)
/// - `[80..88]` nonce (u64 LE)
/// - `[88]` bump (u8)
pub fn decode_attendance_record(
    attendance_pda: [u8; 32],
    raw: &[u8],
) -> Result<OnChainAttendance, String> {
    if raw.len() < 89 {
        return Err(format!(
            "AttendanceRecord data too short ({} bytes)",
            raw.len()
        ));
    }
    if raw[..8] != ATTENDANCE_RECORD_DISCRIMINATOR {
        return Err("AttendanceRecord discriminator mismatch".to_string());
    }

    let mut event = [0u8; 32];
    event.copy_from_slice(&raw[8..40]);
    let mut attendee = [0u8; 32];
    attendee.copy_from_slice(&raw[40..72]);

    let checked_in_at = i64::from_le_bytes(raw[72..80].try_into().unwrap());
    let nonce = u64::from_le_bytes(raw[80..88].try_into().unwrap());
    let bump = raw[88];

    Ok(OnChainAttendance {
        attendance_pda,
        event,
        attendee,
        checked_in_at,
        nonce,
        bump,
    })
}

/// Build the native Solana `Ed25519SigVerify` inline instruction data.
/// Layout:
/// - `[0]`: num_signatures = 1
/// - `[1]`: padding = 0
/// - `[2..16]`: Ed25519SignatureOffsets (all `*_instruction_index = u16::MAX` for inline data)
/// - `[16..48]`: public key (32 bytes)
/// - `[48..112]`: signature (64 bytes)
/// - `[112..]`: message bytes
pub fn build_ed25519_ix_data(
    pubkey: &[u8; 32],
    signature: &[u8; 64],
    message: &[u8],
) -> Vec<u8> {
    let pubkey_offset: u16 = 16;
    let sig_offset: u16 = 16 + 32; // 48
    let msg_offset: u16 = 48 + 64; // 112
    let msg_len: u16 = message.len() as u16;

    let mut data = Vec::with_capacity(112 + message.len());
    data.push(1u8); // num_signatures
    data.push(0u8); // padding
    data.extend_from_slice(&sig_offset.to_le_bytes());
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(&pubkey_offset.to_le_bytes());
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(&msg_offset.to_le_bytes());
    data.extend_from_slice(&msg_len.to_le_bytes());
    data.extend_from_slice(&u16::MAX.to_le_bytes());
    data.extend_from_slice(pubkey);
    data.extend_from_slice(signature);
    data.extend_from_slice(message);
    data
}

/// Build the Anchor `record_attendance(timestamp: i64, nonce: u64)` instruction data.
pub fn build_record_attendance_ix_data(timestamp: i64, nonce: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(24);
    data.extend_from_slice(&anchor_discriminator("record_attendance"));
    data.extend_from_slice(&timestamp.to_le_bytes());
    data.extend_from_slice(&nonce.to_le_bytes());
    data
}

/// Build the Anchor `initialize_event(event_id: String, device_pubkey: [u8; 32])` instruction data.
pub fn build_initialize_event_ix_data(event_id: &str, device_pubkey: &[u8; 32]) -> Vec<u8> {
    let mut data = Vec::with_capacity(8 + 4 + event_id.len() + 32);
    data.extend_from_slice(&anchor_discriminator("initialize_event"));
    data.extend_from_slice(&(event_id.len() as u32).to_le_bytes());
    data.extend_from_slice(event_id.as_bytes());
    data.extend_from_slice(device_pubkey);
    data
}

/// Build the Anchor `set_event_active(is_active: bool)` instruction data.
pub fn build_set_event_active_ix_data(is_active: bool) -> Vec<u8> {
    let mut data = Vec::with_capacity(9);
    data.extend_from_slice(&anchor_discriminator("set_event_active"));
    data.push(u8::from(is_active));
    data
}

/// Build an unsigned Solana legacy transaction calling `set_event_active(is_active)`
/// for browser wallet (Phantom/Solflare) signing.
pub fn build_unsigned_set_event_active_tx(
    program_id: &[u8; 32],
    organizer: &[u8; 32],
    event_pda: &[u8; 32],
    is_active: bool,
    recent_blockhash: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let ix_data = build_set_event_active_ix_data(is_active);

    // Account keys:
    // 0: organizer          (signer, writable — fee payer & event organizer)
    // 1: event_pda          (non-signer, writable)
    // 2: attend_sol_program (non-signer, readonly)
    let accounts: [&[u8; 32]; 3] = [organizer, event_pda, program_id];

    let mut message = Vec::with_capacity(192);
    message.push(1); // num_required_signatures
    message.push(0); // num_readonly_signed_accounts
    message.push(1); // num_readonly_unsigned_accounts
    write_compact_u16(&mut message, accounts.len());
    for acc in accounts {
        message.extend_from_slice(acc);
    }
    message.extend_from_slice(recent_blockhash);
    write_compact_u16(&mut message, 1); // 1 instruction

    // Ix 0: set_event_active — Anchor accounts: [event, organizer]
    let ix_accounts: [u8; 2] = [1, 0];
    message.push(2); // program_id_index
    write_compact_u16(&mut message, ix_accounts.len());
    message.extend_from_slice(&ix_accounts);
    write_compact_u16(&mut message, ix_data.len());
    message.extend_from_slice(&ix_data);

    let mut tx = Vec::with_capacity(1 + 64 + message.len());
    write_compact_u16(&mut tx, 1);
    tx.extend_from_slice(&[0u8; 64]);
    tx.extend_from_slice(&message);
    Ok(tx)
}

fn build_initialize_event_message(
    program_id: &[u8; 32],
    organizer: &[u8; 32],
    event_id: &str,
    device_pubkey: &[u8; 32],
    recent_blockhash: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32]), String> {
    let (event_pda, _) = derive_event_pda(program_id, organizer, event_id);
    let system_program_id = decode_pubkey(SYSTEM_PROGRAM_ID_STR)?;
    let ix_data = build_initialize_event_ix_data(event_id, device_pubkey);

    // Account keys:
    // 0: organizer (signer, writable)
    // 1: event_pda (non-signer, writable)
    // 2: attend_sol_program (readonly)
    // 3: system_program (readonly)
    let accounts: [&[u8; 32]; 4] = [organizer, &event_pda, program_id, &system_program_id];

    let mut message = Vec::with_capacity(256);
    message.push(1); // num_required_signatures
    message.push(0); // num_readonly_signed_accounts
    message.push(2); // num_readonly_unsigned_accounts
    write_compact_u16(&mut message, accounts.len());
    for acc in accounts {
        message.extend_from_slice(acc);
    }
    message.extend_from_slice(recent_blockhash);
    write_compact_u16(&mut message, 1); // 1 instruction

    // Ix 0: initialize_event — Anchor accounts: [event, organizer, system_program]
    let ix_accounts: [u8; 3] = [1, 0, 3];
    message.push(2); // program_id_index
    write_compact_u16(&mut message, ix_accounts.len());
    message.extend_from_slice(&ix_accounts);
    write_compact_u16(&mut message, ix_data.len());
    message.extend_from_slice(&ix_data);

    Ok((message, event_pda))
}

/// Build an unsigned Solana legacy transaction calling `initialize_event(event_id, device_pubkey)`
/// for browser wallet (Phantom/Solflare) signing.
pub fn build_unsigned_initialize_event_tx(
    program_id: &[u8; 32],
    organizer: &[u8; 32],
    event_id: &str,
    device_pubkey: &[u8; 32],
    recent_blockhash: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let (message, _event_pda) = build_initialize_event_message(
        program_id,
        organizer,
        event_id,
        device_pubkey,
        recent_blockhash,
    )?;

    let mut tx = Vec::with_capacity(1 + 64 + message.len());
    write_compact_u16(&mut tx, 1);
    tx.extend_from_slice(&[0u8; 64]);
    tx.extend_from_slice(&message);
    Ok(tx)
}

/// Signed `initialize_event` transaction plus its derived organizer and EventAccount PDA keys.
pub struct PreparedInitEventTx {
    pub tx_bytes: Vec<u8>,
    pub organizer_pubkey: [u8; 32],
    pub event_pda: [u8; 32],
}

/// Build and sign a Solana legacy transaction calling `initialize_event(event_id, device_pubkey)`.
pub fn build_signed_initialize_event_tx(
    program_id: &[u8; 32],
    organizer_secret_32: &[u8; 32],
    event_id: &str,
    device_pubkey: &[u8; 32],
    recent_blockhash: &[u8; 32],
) -> Result<PreparedInitEventTx, String> {
    let signing_key = SigningKey::from_bytes(organizer_secret_32);
    let organizer_pubkey = signing_key.verifying_key().to_bytes();
    let (message, event_pda) = build_initialize_event_message(
        program_id,
        &organizer_pubkey,
        event_id,
        device_pubkey,
        recent_blockhash,
    )?;

    let sig = signing_key.sign(&message).to_bytes();

    let mut tx = Vec::with_capacity(1 + 64 + message.len());
    write_compact_u16(&mut tx, 1);
    tx.extend_from_slice(&sig);
    tx.extend_from_slice(&message);

    Ok(PreparedInitEventTx {
        tx_bytes: tx,
        organizer_pubkey,
        event_pda,
    })
}

/// Encode a Solana compact-u16 length prefix.
fn write_compact_u16(buf: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            buf.push(elem);
            break;
        } else {
            elem |= 0x80;
            buf.push(elem);
        }
    }
}

/// Decode a canonical Solana compact-u16 length prefix.
fn read_compact_u16(raw: &[u8], offset: &mut usize) -> Result<usize, String> {
    let mut value: u32 = 0;
    let mut shift: u32 = 0;
    for byte_idx in 0..3 {
        if *offset >= raw.len() {
            return Err("truncated compact-u16 in transaction".to_string());
        }
        let b = raw[*offset];
        *offset += 1;

        if byte_idx == 2 {
            if (b & 0xfc) != 0 {
                return Err("compact-u16 overflow in transaction".to_string());
            }
            if b == 0 {
                return Err("non-canonical compact-u16 in transaction".to_string());
            }
            value |= (b as u32) << shift;
            return Ok(value as usize);
        }

        if byte_idx > 0 && b == 0 {
            return Err("non-canonical compact-u16 in transaction".to_string());
        }
        value |= ((b & 0x7f) as u32) << shift;
        if (b & 0x80) == 0 {
            return Ok(value as usize);
        }
        shift += 7;
    }
    Err("malformed compact-u16 in transaction".to_string())
}

/// Parse a legacy Solana wire transaction strictly, rejecting versioned (v0+) or malformed transactions.
pub fn parse_legacy_transaction(raw: &[u8]) -> Result<ParsedLegacyTx, String> {
    if raw.is_empty() {
        return Err("empty transaction".to_string());
    }

    let mut offset = 0usize;
    let sig_count = read_compact_u16(raw, &mut offset)?;
    if sig_count == 0 {
        return Err("transaction must contain at least one signature".to_string());
    }
    let sig_bytes = sig_count
        .checked_mul(64)
        .ok_or_else(|| "signature count overflow".to_string())?;
    if offset
        .checked_add(sig_bytes)
        .is_none_or(|end| end > raw.len())
    {
        return Err("truncated transaction signatures".to_string());
    }

    let mut signatures = Vec::with_capacity(sig_count);
    for _ in 0..sig_count {
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&raw[offset..offset + 64]);
        offset += 64;
        signatures.push(sig);
    }

    // Message header: 3 bytes. In Solana wire format, bit 7 set on byte 0 signals a versioned message.
    let message_start = offset;
    if offset + 3 > raw.len() {
        return Err("truncated transaction message header".to_string());
    }
    let num_required_signatures = raw[offset];
    if (num_required_signatures & 0x80) != 0 {
        return Err("versioned Solana transactions are not supported".to_string());
    }
    if num_required_signatures as usize != sig_count {
        return Err(format!(
            "signature count mismatch: tx has {sig_count} signatures but message requires {num_required_signatures}"
        ));
    }
    let num_readonly_signed_accounts = raw[offset + 1];
    let num_readonly_unsigned_accounts = raw[offset + 2];
    offset += 3;

    // Account keys
    let key_count = read_compact_u16(raw, &mut offset)?;
    if key_count < num_required_signatures as usize {
        return Err("fewer account keys than required signatures".to_string());
    }
    let keys_bytes = key_count
        .checked_mul(32)
        .ok_or_else(|| "account key count overflow".to_string())?;
    if offset
        .checked_add(keys_bytes)
        .is_none_or(|end| end > raw.len())
    {
        return Err("truncated transaction account keys".to_string());
    }

    let mut account_keys = Vec::with_capacity(key_count);
    for _ in 0..key_count {
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw[offset..offset + 32]);
        offset += 32;
        account_keys.push(key);
    }

    // Recent blockhash
    if offset + 32 > raw.len() {
        return Err("truncated transaction blockhash".to_string());
    }
    let mut recent_blockhash = [0u8; 32];
    recent_blockhash.copy_from_slice(&raw[offset..offset + 32]);
    offset += 32;

    // Compiled instructions
    let ix_count = read_compact_u16(raw, &mut offset)?;
    let mut instructions = Vec::with_capacity(ix_count);
    for _ in 0..ix_count {
        if offset >= raw.len() {
            return Err("truncated instruction program_id_index".to_string());
        }
        let program_id_index = raw[offset];
        offset += 1;
        if (program_id_index as usize) >= account_keys.len() {
            return Err("instruction program_id_index out of bounds".to_string());
        }

        let acc_len = read_compact_u16(raw, &mut offset)?;
        if offset
            .checked_add(acc_len)
            .is_none_or(|end| end > raw.len())
        {
            return Err("truncated instruction account indices".to_string());
        }
        let accounts = raw[offset..offset + acc_len].to_vec();
        for &idx in &accounts {
            if (idx as usize) >= account_keys.len() {
                return Err("instruction account index out of bounds".to_string());
            }
        }
        offset += acc_len;

        let data_len = read_compact_u16(raw, &mut offset)?;
        if offset
            .checked_add(data_len)
            .is_none_or(|end| end > raw.len())
        {
            return Err("truncated instruction data".to_string());
        }
        let data = raw[offset..offset + data_len].to_vec();
        offset += data_len;

        instructions.push(ParsedInstruction {
            program_id_index,
            accounts,
            data,
        });
    }

    if offset != raw.len() {
        return Err(format!(
            "unexpected trailing bytes in transaction ({} extra bytes)",
            raw.len() - offset
        ));
    }

    Ok(ParsedLegacyTx {
        signatures,
        num_required_signatures,
        num_readonly_signed_accounts,
        num_readonly_unsigned_accounts,
        account_keys,
        recent_blockhash,
        instructions,
        message_bytes: raw[message_start..].to_vec(),
    })
}

/// Verify every required Ed25519 transaction signature locally over the serialized message bytes.
fn verify_tx_signatures(tx: &ParsedLegacyTx) -> Result<(), String> {
    let required = tx.num_required_signatures as usize;
    if tx.signatures.len() != required || tx.account_keys.len() < required {
        return Err("transaction signature section does not match required signers".to_string());
    }
    for i in 0..required {
        verify_ed25519_signature(&tx.account_keys[i], &tx.message_bytes, &tx.signatures[i])
            .map_err(|_| format!("invalid wallet Ed25519 transaction signature at index {i}"))?;
    }
    Ok(())
}

/// Filter out up to 2 optional `ComputeBudget111111111111111111111111111111` instructions,
/// returning all remaining instructions with their original transaction indices.
fn extract_non_budget_instructions(
    tx: &ParsedLegacyTx,
) -> Result<Vec<(usize, &ParsedInstruction)>, String> {
    let compute_budget_id = decode_pubkey(COMPUTE_BUDGET_PROGRAM_ID_STR)?;
    let mut budget_count = 0usize;
    let mut non_budget = Vec::new();

    for (idx, ix) in tx.instructions.iter().enumerate() {
        let prog_id = tx.account_keys[ix.program_id_index as usize];
        if prog_id == compute_budget_id {
            budget_count += 1;
            if budget_count > 2 {
                return Err(
                    "transaction contains too many ComputeBudget instructions (max 2)".to_string(),
                );
            }
        } else {
            non_budget.push((idx, ix));
        }
    }

    Ok(non_budget)
}

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .ok_or_else(|| "truncated Ed25519SigVerify header".to_string())?
        .try_into()
        .map_err(|_| "invalid Ed25519SigVerify header".to_string())?;
    Ok(u16::from_le_bytes(bytes))
}

/// Strictly verify an inline `Ed25519SigVerify` instruction matching the on-chain Anchor parser
/// (`u16::MAX` inline offsets, 1 signature, exact device pubkey, exact message, valid Ed25519 sig).
fn verify_inline_ed25519_ix(
    ix: &ParsedInstruction,
    expected_device_pubkey: &[u8; 32],
    expected_message: &[u8],
) -> Result<(), String> {
    if !ix.accounts.is_empty() {
        return Err("Ed25519SigVerify instruction must not reference accounts".to_string());
    }
    let data = ix.data.as_slice();
    if data.len() < 16 {
        return Err("Ed25519SigVerify instruction data too short".to_string());
    }
    if data[0] != 1 || data[1] != 0 {
        return Err("Ed25519SigVerify instruction must verify exactly 1 signature".to_string());
    }

    let sig_offset = read_u16_le(data, 2)? as usize;
    let sig_ix_idx = read_u16_le(data, 4)?;
    let pubkey_offset = read_u16_le(data, 6)? as usize;
    let pubkey_ix_idx = read_u16_le(data, 8)?;
    let msg_offset = read_u16_le(data, 10)? as usize;
    let msg_size = read_u16_le(data, 12)? as usize;
    let msg_ix_idx = read_u16_le(data, 14)?;

    if sig_ix_idx != u16::MAX || pubkey_ix_idx != u16::MAX || msg_ix_idx != u16::MAX {
        return Err(
            "Ed25519SigVerify instruction must use inline offsets (u16::MAX)".to_string(),
        );
    }

    let sig_end = sig_offset
        .checked_add(64)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| "Ed25519SigVerify signature slice out of bounds".to_string())?;
    let pubkey_end = pubkey_offset
        .checked_add(32)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| "Ed25519SigVerify pubkey slice out of bounds".to_string())?;
    let msg_end = msg_offset
        .checked_add(msg_size)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| "Ed25519SigVerify message slice out of bounds".to_string())?;

    let pubkey_slice = &data[pubkey_offset..pubkey_end];
    if pubkey_slice != expected_device_pubkey {
        return Err("Ed25519SigVerify public key does not match authorized device".to_string());
    }

    let msg_slice = &data[msg_offset..msg_end];
    if msg_slice != expected_message {
        return Err(
            "Ed25519SigVerify message does not match expected event_id:timestamp:nonce".to_string(),
        );
    }

    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&data[sig_offset..sig_end]);
    verify_device_signature(expected_device_pubkey, msg_slice, &sig_bytes)?;

    Ok(())
}

/// Validate a base64-encoded legacy Solana transaction BEFORE relaying to RPC.
/// Enforces:
/// - Legacy wire format only; 0..=2 optional `ComputeBudget` instructions and NO other extra ixs.
/// - Exact non-budget sequence `[Ed25519SigVerify, attend_sol::record_attendance]` with
///   `Ed25519SigVerify` immediately preceding (`idx - 1`) `record_attendance`.
/// - Valid inline `Ed25519SigVerify` proof for `expected_device_pubkey` over `"{event_id}:{ts}:{nonce}"`.
/// - Exact 6 accounts on `record_attendance`:
///   `[event_pda, attendance_pda, used_nonce_pda, attendee (signer), instructions_sysvar, system_program]`.
/// - Valid attendee Ed25519 transaction signature(s) over exact serialized message bytes.
pub fn validate_attendance_tx(
    signed_tx_b64: &str,
    expected_program_id: &[u8; 32],
    expected_event_pda: &[u8; 32],
    expected_event_id: &str,
    expected_device_pubkey: &[u8; 32],
) -> Result<ValidatedAttendanceTx, String> {
    let raw = B64_STD
        .decode(signed_tx_b64.trim())
        .map_err(|e| format!("invalid base64 transaction: {e}"))?;
    let tx = parse_legacy_transaction(&raw)?;
    let non_budget = extract_non_budget_instructions(&tx)?;

    if non_budget.len() != 2 {
        return Err(format!(
            "attendance transaction must contain exactly Ed25519SigVerify and record_attendance instructions (found {} non-budget instructions)",
            non_budget.len()
        ));
    }

    let (ed_idx, ed_ix) = non_budget[0];
    let (rec_idx, rec_ix) = non_budget[1];

    if rec_idx != ed_idx + 1 {
        return Err(
            "Ed25519SigVerify instruction must immediately precede record_attendance".to_string(),
        );
    }

    let ed25519_program_id = decode_pubkey(ED25519_PROGRAM_ID_STR)?;
    let instructions_sysvar_id = decode_pubkey(INSTRUCTIONS_SYSVAR_ID_STR)?;
    let system_program_id = decode_pubkey(SYSTEM_PROGRAM_ID_STR)?;

    if tx.account_keys[ed_ix.program_id_index as usize] != ed25519_program_id {
        return Err("first non-budget instruction must invoke Ed25519SigVerify".to_string());
    }

    if tx.account_keys[rec_ix.program_id_index as usize] != *expected_program_id {
        return Err(
            "second non-budget instruction must invoke the configured attend_sol program"
                .to_string(),
        );
    }

    let disc = anchor_discriminator("record_attendance");
    if rec_ix.data.len() != 24 || rec_ix.data[..8] != disc {
        return Err("invalid attend_sol::record_attendance instruction data".to_string());
    }

    // Anchor account order (6 accounts):
    // [event, attendance, used_nonce, attendee, instructions_sysvar, system_program]
    if rec_ix.accounts.len() != 6 {
        return Err(format!(
            "record_attendance instruction must reference exactly 6 accounts, got {}",
            rec_ix.accounts.len()
        ));
    }

    let event_key = tx.account_keys[rec_ix.accounts[0] as usize];
    if event_key != *expected_event_pda {
        return Err(format!(
            "transaction references wrong event PDA '{}' (expected '{}')",
            encode_pubkey(&event_key),
            encode_pubkey(expected_event_pda)
        ));
    }

    let attendee_idx = rec_ix.accounts[3] as usize;
    if attendee_idx >= tx.num_required_signatures as usize {
        return Err("attendee account must be a transaction signer".to_string());
    }
    let attendee = tx.account_keys[attendee_idx];

    let timestamp = i64::from_le_bytes(rec_ix.data[8..16].try_into().unwrap());
    let nonce = u64::from_le_bytes(rec_ix.data[16..24].try_into().unwrap());

    let (expected_attendance_pda, _) =
        derive_attendance_pda(expected_program_id, expected_event_pda, &attendee);
    let attendance_pda = tx.account_keys[rec_ix.accounts[1] as usize];
    if attendance_pda != expected_attendance_pda {
        return Err("transaction references invalid attendance PDA".to_string());
    }

    let (expected_used_nonce_pda, _) =
        derive_used_nonce_pda(expected_program_id, expected_event_pda, nonce);
    let used_nonce_pda = tx.account_keys[rec_ix.accounts[2] as usize];
    if used_nonce_pda != expected_used_nonce_pda {
        return Err("transaction references invalid used_nonce PDA".to_string());
    }

    if tx.account_keys[rec_ix.accounts[4] as usize] != instructions_sysvar_id {
        return Err("record_attendance instruction references invalid instructions sysvar".to_string());
    }
    if tx.account_keys[rec_ix.accounts[5] as usize] != system_program_id {
        return Err("record_attendance instruction references invalid system program".to_string());
    }

    let expected_msg = build_attendance_message(expected_event_id, timestamp, nonce);
    verify_inline_ed25519_ix(ed_ix, expected_device_pubkey, expected_msg.as_bytes())?;

    verify_tx_signatures(&tx)?;

    Ok(ValidatedAttendanceTx {
        attendee,
        attendance_pda,
        used_nonce_pda,
        timestamp,
        nonce,
    })
}

/// Validate a base64-encoded legacy Solana transaction invoking `initialize_event`
/// for the expected program, event PDA, organizer signer, event_id, and device pubkey.
/// Rejects extra non-ComputeBudget instructions and verifies wallet Ed25519 signature locally.
pub fn validate_initialize_event_tx(
    signed_tx_b64: &str,
    expected_program_id: &[u8; 32],
    expected_event_pda: &[u8; 32],
    expected_organizer: &[u8; 32],
    expected_event_id: &str,
    expected_device_pubkey: &[u8; 32],
) -> Result<(), String> {
    let raw = B64_STD
        .decode(signed_tx_b64.trim())
        .map_err(|e| format!("invalid base64 transaction: {e}"))?;
    let tx = parse_legacy_transaction(&raw)?;
    let non_budget = extract_non_budget_instructions(&tx)?;

    if non_budget.len() != 1 {
        return Err(format!(
            "initialize_event transaction must contain exactly 1 non-budget instruction (found {})",
            non_budget.len()
        ));
    }

    let (_, ix) = non_budget[0];
    if tx.account_keys[ix.program_id_index as usize] != *expected_program_id {
        return Err("transaction does not invoke the configured attend_sol program".to_string());
    }

    let expected_ix_data = build_initialize_event_ix_data(expected_event_id, expected_device_pubkey);
    if ix.data.len() < 8 || ix.data[..8] != expected_ix_data[..8] {
        return Err("transaction does not invoke attend_sol::initialize_event".to_string());
    }
    if ix.data != expected_ix_data {
        return Err(
            "initialize_event instruction arguments do not match expected event_id or device_pubkey"
                .to_string(),
        );
    }

    // Anchor account order: [event, organizer, system_program]
    if ix.accounts.len() != 3 {
        return Err(format!(
            "initialize_event instruction must reference exactly 3 accounts, got {}",
            ix.accounts.len()
        ));
    }
    let event_key = tx.account_keys[ix.accounts[0] as usize];
    if event_key != *expected_event_pda {
        return Err("initialize_event instruction references wrong event PDA".to_string());
    }
    let organizer_idx = ix.accounts[1] as usize;
    if organizer_idx >= tx.num_required_signatures as usize {
        return Err("organizer account must be a transaction signer".to_string());
    }
    let organizer_key = tx.account_keys[organizer_idx];
    if organizer_key != *expected_organizer {
        return Err("initialize_event instruction references wrong organizer".to_string());
    }
    let system_program_id = decode_pubkey(SYSTEM_PROGRAM_ID_STR)?;
    if tx.account_keys[ix.accounts[2] as usize] != system_program_id {
        return Err("initialize_event instruction references invalid system program".to_string());
    }

    verify_tx_signatures(&tx)?;
    Ok(())
}

/// Validate a base64-encoded legacy Solana transaction invoking `set_event_active(expected_is_active)`
/// for the expected program, event PDA, and organizer signer.
/// Rejects extra non-ComputeBudget instructions and verifies wallet Ed25519 signature locally.
pub fn validate_set_event_active_tx(
    signed_tx_b64: &str,
    expected_program_id: &[u8; 32],
    expected_event_pda: &[u8; 32],
    expected_organizer: &[u8; 32],
    expected_is_active: bool,
) -> Result<(), String> {
    let raw = B64_STD
        .decode(signed_tx_b64.trim())
        .map_err(|e| format!("invalid base64 transaction: {e}"))?;
    let tx = parse_legacy_transaction(&raw)?;
    let non_budget = extract_non_budget_instructions(&tx)?;

    if non_budget.len() != 1 {
        return Err(format!(
            "set_event_active transaction must contain exactly 1 non-budget instruction (found {})",
            non_budget.len()
        ));
    }

    let (_, ix) = non_budget[0];
    if tx.account_keys[ix.program_id_index as usize] != *expected_program_id {
        return Err("transaction does not invoke the configured attend_sol program".to_string());
    }

    let expected_ix_data = build_set_event_active_ix_data(expected_is_active);
    if ix.data.len() < 8 || ix.data[..8] != expected_ix_data[..8] {
        return Err("transaction does not invoke attend_sol::set_event_active".to_string());
    }
    if ix.data != expected_ix_data {
        return Err(
            "set_event_active instruction argument does not match expected is_active flag"
                .to_string(),
        );
    }

    // Anchor account order: [event, organizer]
    if ix.accounts.len() != 2 {
        return Err(format!(
            "set_event_active instruction must reference exactly 2 accounts, got {}",
            ix.accounts.len()
        ));
    }
    let event_key = tx.account_keys[ix.accounts[0] as usize];
    if event_key != *expected_event_pda {
        return Err("set_event_active instruction references wrong event PDA".to_string());
    }
    let organizer_idx = ix.accounts[1] as usize;
    if organizer_idx >= tx.num_required_signatures as usize {
        return Err("organizer account must be a transaction signer".to_string());
    }
    let organizer_key = tx.account_keys[organizer_idx];
    if organizer_key != *expected_organizer {
        return Err("set_event_active instruction references wrong organizer".to_string());
    }

    verify_tx_signatures(&tx)?;
    Ok(())
}

/// Build an unsigned Solana legacy transaction containing:
/// - Ix 0: Native `Ed25519SigVerify` instruction for the ESP32-S3 hardware signature
/// - Ix 1: `attend_sol::record_attendance(timestamp, nonce)`
///
/// The single required signer (`attendee`) signs this transaction in Phantom/Solflare.
#[allow(clippy::too_many_arguments)]
pub fn build_unsigned_attendance_tx(
    program_id: &[u8; 32],
    event_pda: &[u8; 32],
    attendance_pda: &[u8; 32],
    attendee: &[u8; 32],
    device_pubkey: &[u8; 32],
    device_signature: &[u8; 64],
    message: &[u8],
    timestamp: i64,
    nonce: u64,
    recent_blockhash: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let ed25519_program_id = decode_pubkey(ED25519_PROGRAM_ID_STR)?;
    let instructions_sysvar_id = decode_pubkey(INSTRUCTIONS_SYSVAR_ID_STR)?;
    let system_program_id = decode_pubkey(SYSTEM_PROGRAM_ID_STR)?;
    let (used_nonce_pda, _) = derive_used_nonce_pda(program_id, event_pda, nonce);

    let ed25519_data = build_ed25519_ix_data(device_pubkey, device_signature, message);
    let anchor_data = build_record_attendance_ix_data(timestamp, nonce);

    // Account keys ordered by Solana privilege rules:
    // 0: attendee             (signer, writable)
    // 1: event_pda            (non-signer, writable)
    // 2: attendance_pda       (non-signer, writable)
    // 3: used_nonce_pda       (non-signer, writable)
    // 4: ed25519_program      (non-signer, readonly)
    // 5: attend_sol_program   (non-signer, readonly)
    // 6: instructions_sysvar  (non-signer, readonly)
    // 7: system_program       (non-signer, readonly)
    let accounts: [&[u8; 32]; 8] = [
        attendee,
        event_pda,
        attendance_pda,
        &used_nonce_pda,
        &ed25519_program_id,
        program_id,
        &instructions_sysvar_id,
        &system_program_id,
    ];

    let mut tx = Vec::with_capacity(544);

    // Signatures section: 1 empty 64-byte signature slot for `attendee`.
    write_compact_u16(&mut tx, 1);
    tx.extend_from_slice(&[0u8; 64]);

    // Message header:
    // num_required_signatures = 1
    // num_readonly_signed_accounts = 0
    // num_readonly_unsigned_accounts = 4 (indices 4, 5, 6, 7)
    tx.push(1);
    tx.push(0);
    tx.push(4);

    // Account keys
    write_compact_u16(&mut tx, accounts.len());
    for acc in accounts {
        tx.extend_from_slice(acc);
    }

    // Recent blockhash
    tx.extend_from_slice(recent_blockhash);

    // Instructions (2)
    write_compact_u16(&mut tx, 2);

    // Instruction 0: Ed25519SigVerify
    tx.push(4); // program_id_index
    write_compact_u16(&mut tx, 0); // 0 accounts
    write_compact_u16(&mut tx, ed25519_data.len());
    tx.extend_from_slice(&ed25519_data);

    // Instruction 1: attend_sol::record_attendance
    // Anchor account order: [event, attendance, used_nonce, attendee, instructions_sysvar, system_program]
    let ix1_accounts: [u8; 6] = [1, 2, 3, 0, 6, 7];
    tx.push(5); // program_id_index
    write_compact_u16(&mut tx, ix1_accounts.len());
    tx.extend_from_slice(&ix1_accounts);
    write_compact_u16(&mut tx, anchor_data.len());
    tx.extend_from_slice(&anchor_data);

    Ok(tx)
}

#[derive(Clone)]
struct CachedValue<T> {
    fetched_at: Instant,
    value: T,
}

type EventsCacheKey = ([u8; 32], [u8; 32]);

#[derive(Default)]
struct RpcCache {
    events: HashMap<EventsCacheKey, CachedValue<Vec<OnChainEvent>>>,
    attendees: HashMap<[u8; 32], CachedValue<Vec<OnChainAttendance>>>,
}

/// Lightweight Solana JSON-RPC client using `reqwest` with 15s TTL caching for history queries.
#[derive(Clone)]
pub struct SolanaRpcClient {
    http: reqwest::Client,
    rpc_url: String,
    cache: Arc<RwLock<RpcCache>>,
}

#[derive(Serialize)]
struct RpcRequest<'a, T: Serialize> {
    jsonrpc: &'static str,
    id: u64,
    method: &'a str,
    params: T,
}

#[derive(Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<RpcError>,
}

#[derive(Deserialize, Debug)]
struct RpcError {
    code: i64,
    message: String,
}

impl SolanaRpcClient {
    pub fn new(rpc_url: String) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .expect("failed to build reqwest client"),
            rpc_url,
            cache: Arc::new(RwLock::new(RpcCache::default())),
        }
    }

    pub async fn invalidate_events_cache(&self) {
        self.cache.write().await.events.clear();
    }

    pub async fn invalidate_attendees_cache(&self, event_pda: &[u8; 32]) {
        self.cache.write().await.attendees.remove(event_pda);
    }

    pub async fn invalidate_all_caches(&self) {
        let mut cache = self.cache.write().await;
        cache.events.clear();
        cache.attendees.clear();
    }

    async fn rpc_call<T: for<'de> Deserialize<'de>>(
        &self,
        id: u64,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, String> {
        let body = RpcRequest {
            jsonrpc: "2.0",
            id,
            method,
            params,
        };

        let http_resp = self
            .http
            .post(&self.rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("{method} RPC request failed: {e}"))?;

        let status = http_resp.status();
        if !status.is_success() {
            return Err(format!("{method} RPC HTTP error: {status}"));
        }

        let resp: RpcResponse<T> = http_resp
            .json()
            .await
            .map_err(|e| format!("{method} RPC JSON parse failed: {e}"))?;

        if let Some(err) = resp.error {
            return Err(format!(
                "Solana RPC {method} error ({}): {}",
                err.code, err.message
            ));
        }

        resp.result
            .ok_or_else(|| format!("missing result in {method} RPC response"))
    }

    pub async fn get_latest_blockhash(&self) -> Result<[u8; 32], String> {
        #[derive(Deserialize)]
        struct BlockhashValue {
            blockhash: String,
        }
        #[derive(Deserialize)]
        struct BlockhashResult {
            value: BlockhashValue,
        }

        let res: BlockhashResult = self
            .rpc_call(
                1,
                "getLatestBlockhash",
                serde_json::json!([{ "commitment": "confirmed" }]),
            )
            .await?;
        decode_pubkey(&res.value.blockhash)
    }

    pub async fn send_signed_transaction(&self, signed_tx_b64: &str) -> Result<String, String> {
        self.rpc_call(
            2,
            "sendTransaction",
            serde_json::json!([
                signed_tx_b64,
                {
                    "encoding": "base64",
                    "preflightCommitment": "confirmed",
                    "skipPreflight": false
                }
            ]),
        )
        .await
    }

    /// Poll `getSignatureStatuses` until confirmed or timeout (~30s).
    pub async fn confirm_transaction(&self, tx_sig: &str) -> Result<(), String> {
        #[derive(Deserialize)]
        struct StatusItem {
            #[serde(rename = "confirmationStatus")]
            confirmation_status: Option<String>,
            err: Option<serde_json::Value>,
        }
        #[derive(Deserialize)]
        struct StatusResult {
            value: Vec<Option<StatusItem>>,
        }

        for _ in 0..30 {
            let result: StatusResult = self
                .rpc_call(
                    3,
                    "getSignatureStatuses",
                    serde_json::json!([[tx_sig], { "searchTransactionHistory": true }]),
                )
                .await?;

            if let Some(Some(status)) = result.value.first() {
                if let Some(err) = &status.err {
                    return Err(format!("Transaction failed on-chain: {err}"));
                }
                if matches!(
                    status.confirmation_status.as_deref(),
                    Some("confirmed") | Some("finalized")
                ) {
                    return Ok(());
                }
            }

            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        Err("Transaction confirmation timed out after 30s".to_string())
    }

    /// Fetch and decode a single `EventAccount` by PDA, verifying program ownership.
    pub async fn fetch_event_account(
        &self,
        program_id: &[u8; 32],
        event_pda: &[u8; 32],
    ) -> Result<Option<OnChainEvent>, String> {
        #[derive(Deserialize)]
        struct AccountValue {
            owner: String,
            data: (String, String),
        }
        #[derive(Deserialize)]
        struct AccountResult {
            value: Option<AccountValue>,
        }

        let event_pda_b58 = encode_pubkey(event_pda);
        let result: AccountResult = self
            .rpc_call(
                4,
                "getAccountInfo",
                serde_json::json!([event_pda_b58, { "encoding": "base64", "commitment": "confirmed" }]),
            )
            .await?;

        let Some(account) = result.value else {
            return Ok(None);
        };

        if account.owner != encode_pubkey(program_id) {
            return Err(format!(
                "Account {event_pda_b58} is not owned by program {}",
                encode_pubkey(program_id)
            ));
        }

        let raw = B64_STD
            .decode(&account.data.0)
            .map_err(|e| format!("base64 decode account data failed: {e}"))?;
        let decoded = decode_event_account(*event_pda, &raw)?;
        Ok(Some(decoded))
    }

    /// Fetch the on-chain `EventAccount` attendee count if already initialized on Devnet.
    pub async fn fetch_event_attendee_count(
        &self,
        event_pda_b58: &str,
    ) -> Result<Option<u64>, String> {
        #[derive(Deserialize)]
        struct AccountValue {
            data: (String, String),
        }
        #[derive(Deserialize)]
        struct AccountResult {
            value: Option<AccountValue>,
        }

        let result: AccountResult = self
            .rpc_call(
                4,
                "getAccountInfo",
                serde_json::json!([event_pda_b58, { "encoding": "base64", "commitment": "confirmed" }]),
            )
            .await?;

        let Some(account) = result.value else {
            return Ok(None);
        };

        let raw = B64_STD
            .decode(&account.data.0)
            .map_err(|e| format!("base64 decode account data failed: {e}"))?;
        let event_pda = decode_pubkey(event_pda_b58)?;
        let decoded = decode_event_account(event_pda, &raw)?;
        Ok(Some(decoded.attendee_count))
    }

    /// Fetch all `EventAccount` PDAs bound to `device_pubkey` via `getProgramAccounts` (15s TTL cache).
    pub async fn fetch_events_for_device(
        &self,
        program_id: &[u8; 32],
        device_pubkey: &[u8; 32],
    ) -> Result<Vec<OnChainEvent>, String> {
        let cache_key = (*program_id, *device_pubkey);
        {
            let cache = self.cache.read().await;
            if let Some(entry) = cache.events.get(&cache_key) {
                if entry.fetched_at.elapsed() < CACHE_TTL {
                    return Ok(entry.value.clone());
                }
            }
        }

        #[derive(Deserialize)]
        struct ProgramAccountData {
            data: (String, String),
        }
        #[derive(Deserialize)]
        struct ProgramAccountItem {
            pubkey: String,
            account: ProgramAccountData,
        }

        let disc_b58 = bs58::encode(EVENT_ACCOUNT_DISCRIMINATOR).into_string();
        let device_b58 = encode_pubkey(device_pubkey);

        let items: Vec<ProgramAccountItem> = self
            .rpc_call(
                5,
                "getProgramAccounts",
                serde_json::json!([
                    encode_pubkey(program_id),
                    {
                        "encoding": "base64",
                        "commitment": "confirmed",
                        "filters": [
                            { "memcmp": { "offset": 0, "bytes": disc_b58 } },
                            { "memcmp": { "offset": 40, "bytes": device_b58 } }
                        ]
                    }
                ]),
            )
            .await?;

        let mut events = Vec::with_capacity(items.len());
        for item in items {
            let pda = match decode_pubkey(&item.pubkey) {
                Ok(k) => k,
                Err(_) => continue,
            };
            let raw = match B64_STD.decode(&item.account.data.0) {
                Ok(b) => b,
                Err(_) => continue,
            };
            if let Ok(ev) = decode_event_account(pda, &raw) {
                if ev.device_pubkey == *device_pubkey {
                    events.push(ev);
                }
            }
        }

        events.sort_by(|a, b| {
            b.attendee_count
                .cmp(&a.attendee_count)
                .then_with(|| a.event_id.cmp(&b.event_id))
        });

        self.cache.write().await.events.insert(
            cache_key,
            CachedValue {
                fetched_at: Instant::now(),
                value: events.clone(),
            },
        );

        Ok(events)
    }

    /// Fetch all `AttendanceRecord` PDAs for `event_pda` via `getProgramAccounts` (15s TTL cache),
    /// sorted by `checked_in_at` descending.
    pub async fn fetch_event_attendees(
        &self,
        program_id: &[u8; 32],
        event_pda: &[u8; 32],
    ) -> Result<Vec<OnChainAttendance>, String> {
        {
            let cache = self.cache.read().await;
            if let Some(entry) = cache.attendees.get(event_pda) {
                if entry.fetched_at.elapsed() < CACHE_TTL {
                    return Ok(entry.value.clone());
                }
            }
        }

        #[derive(Deserialize)]
        struct ProgramAccountData {
            data: (String, String),
        }
        #[derive(Deserialize)]
        struct ProgramAccountItem {
            pubkey: String,
            account: ProgramAccountData,
        }

        let disc_b58 = bs58::encode(ATTENDANCE_RECORD_DISCRIMINATOR).into_string();
        let event_b58 = encode_pubkey(event_pda);

        let items: Vec<ProgramAccountItem> = self
            .rpc_call(
                6,
                "getProgramAccounts",
                serde_json::json!([
                    encode_pubkey(program_id),
                    {
                        "encoding": "base64",
                        "commitment": "confirmed",
                        "filters": [
                            { "memcmp": { "offset": 0, "bytes": disc_b58 } },
                            { "memcmp": { "offset": 8, "bytes": event_b58 } }
                        ]
                    }
                ]),
            )
            .await?;

        let mut records = Vec::with_capacity(items.len());
        for item in items {
            let pda = match decode_pubkey(&item.pubkey) {
                Ok(k) => k,
                Err(_) => continue,
            };
            let raw = match B64_STD.decode(&item.account.data.0) {
                Ok(b) => b,
                Err(_) => continue,
            };
            if let Ok(rec) = decode_attendance_record(pda, &raw) {
                if rec.event == *event_pda {
                    records.push(rec);
                }
            }
        }

        records.sort_by(|a, b| {
            b.checked_in_at
                .cmp(&a.checked_in_at)
                .then_with(|| b.nonce.cmp(&a.nonce))
        });

        self.cache.write().await.attendees.insert(
            *event_pda,
            CachedValue {
                fetched_at: Instant::now(),
                value: records.clone(),
            },
        );

        Ok(records)
    }
}

/// Extract the fee-payer/attendee pubkey (account key index 0) from a signed legacy Solana tx.
pub fn extract_attendee_from_signed_tx(signed_tx_b64: &str) -> Result<String, String> {
    let raw = B64_STD
        .decode(signed_tx_b64.trim())
        .map_err(|e| format!("invalid base64 transaction: {e}"))?;
    let tx = parse_legacy_transaction(&raw)?;
    Ok(encode_pubkey(&tx.account_keys[0]))
}

#[cfg(test)]
pub(crate) fn sign_single_signer_legacy_tx(unsigned_tx: &[u8], signing_key: &SigningKey) -> Vec<u8> {
    let parsed = parse_legacy_transaction(unsigned_tx).expect("valid unsigned legacy tx");
    assert_eq!(parsed.num_required_signatures, 1);
    let sig = signing_key.sign(&parsed.message_bytes).to_bytes();
    let mut signed = Vec::with_capacity(1 + 64 + parsed.message_bytes.len());
    write_compact_u16(&mut signed, 1);
    signed.extend_from_slice(&sig);
    signed.extend_from_slice(&parsed.message_bytes);
    signed
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Rebuild a single-signer legacy tx with custom instructions and extra readonly accounts,
    /// signed by `signer_key`.
    fn build_custom_signed_tx(
        signer_key: &SigningKey,
        extra_writable: &[[u8; 32]],
        readonly: &[[u8; 32]],
        instructions: &[(u8, Vec<u8>, Vec<u8>)],
    ) -> Vec<u8> {
        let signer_pk = signer_key.verifying_key().to_bytes();
        let mut keys = Vec::new();
        keys.push(signer_pk);
        keys.extend_from_slice(extra_writable);
        keys.extend_from_slice(readonly);

        let mut message = Vec::new();
        message.push(1); // num_required_signatures
        message.push(0); // num_readonly_signed_accounts
        message.push(readonly.len() as u8);
        write_compact_u16(&mut message, keys.len());
        for k in &keys {
            message.extend_from_slice(k);
        }
        message.extend_from_slice(&[9u8; 32]); // recent_blockhash
        write_compact_u16(&mut message, instructions.len());
        for (prog_idx, accs, data) in instructions {
            message.push(*prog_idx);
            write_compact_u16(&mut message, accs.len());
            message.extend_from_slice(accs);
            write_compact_u16(&mut message, data.len());
            message.extend_from_slice(data);
        }

        let sig = signer_key.sign(&message).to_bytes();
        let mut tx = Vec::with_capacity(1 + 64 + message.len());
        write_compact_u16(&mut tx, 1);
        tx.extend_from_slice(&sig);
        tx.extend_from_slice(&message);
        tx
    }

    #[test]
    fn test_ed25519_verify_and_tx_build() {
        let device_sk = SigningKey::from_bytes(&[7u8; 32]);
        let device_pubkey = device_sk.verifying_key().to_bytes();
        let attendee_sk = SigningKey::from_bytes(&[4u8; 32]);
        let attendee = attendee_sk.verifying_key().to_bytes();

        let msg = build_attendance_message("d3p26", 1_764_259_200, 424242);
        let sig = device_sk.sign(msg.as_bytes()).to_bytes();

        // Test base64url & standard base64 roundtrips
        let sig_b64url = B64_URL.encode(sig);
        assert_eq!(sig_b64url.len(), 86);
        assert_eq!(decode_signature(&sig_b64url).unwrap(), sig);
        assert_eq!(decode_signature_b64(&B64_STD.encode(sig)).unwrap(), sig);

        verify_device_signature(&device_pubkey, msg.as_bytes(), &sig).unwrap();

        // Tampered message must fail
        assert!(
            verify_device_signature(&device_pubkey, b"d3p26:1764259200:999999", &sig).is_err()
        );

        // Build unsigned tx, verify exact wire layout, sign it, and validate it
        let program_id = [2u8; 32];
        let organizer = [3u8; 32];
        let (event_pda, _) = derive_event_pda(&program_id, &organizer, "d3p26");
        let (attendance_pda, _) = derive_attendance_pda(&program_id, &event_pda, &attendee);
        let (used_nonce_pda, _) = derive_used_nonce_pda(&program_id, &event_pda, 424242);

        let unsigned_tx = build_unsigned_attendance_tx(
            &program_id,
            &event_pda,
            &attendance_pda,
            &attendee,
            &device_pubkey,
            &sig,
            msg.as_bytes(),
            1_764_259_200,
            424242,
            &[9u8; 32],
        )
        .unwrap();

        // Verify exact 8-account layout and 6-account record_attendance instruction
        let parsed = parse_legacy_transaction(&unsigned_tx).unwrap();
        assert_eq!(parsed.num_required_signatures, 1);
        assert_eq!(parsed.num_readonly_signed_accounts, 0);
        assert_eq!(parsed.num_readonly_unsigned_accounts, 4);
        assert_eq!(parsed.account_keys.len(), 8);
        assert_eq!(parsed.account_keys[0], attendee);
        assert_eq!(parsed.account_keys[1], event_pda);
        assert_eq!(parsed.account_keys[2], attendance_pda);
        assert_eq!(parsed.account_keys[3], used_nonce_pda);
        assert_eq!(
            parsed.account_keys[4],
            decode_pubkey(ED25519_PROGRAM_ID_STR).unwrap()
        );
        assert_eq!(parsed.account_keys[5], program_id);
        assert_eq!(
            parsed.account_keys[6],
            decode_pubkey(INSTRUCTIONS_SYSVAR_ID_STR).unwrap()
        );
        assert_eq!(
            parsed.account_keys[7],
            decode_pubkey(SYSTEM_PROGRAM_ID_STR).unwrap()
        );
        assert_eq!(parsed.instructions.len(), 2);
        assert_eq!(parsed.instructions[0].program_id_index, 4);
        assert!(parsed.instructions[0].accounts.is_empty());
        assert_eq!(parsed.instructions[1].program_id_index, 5);
        assert_eq!(parsed.instructions[1].accounts, vec![1, 2, 3, 0, 6, 7]);

        // Unsigned tx (all-zero wallet signature) MUST be rejected locally
        assert!(validate_attendance_tx(
            &B64_STD.encode(&unsigned_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());

        // Signed tx MUST pass
        let signed_tx = sign_single_signer_legacy_tx(&unsigned_tx, &attendee_sk);
        let tx_b64 = B64_STD.encode(&signed_tx);
        let extracted = extract_attendee_from_signed_tx(&tx_b64).unwrap();
        assert_eq!(extracted, encode_pubkey(&attendee));

        let validated = validate_attendance_tx(
            &tx_b64,
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey,
        )
        .unwrap();
        assert_eq!(validated.attendee, attendee);
        assert_eq!(validated.attendance_pda, attendance_pda);
        assert_eq!(validated.used_nonce_pda, used_nonce_pda);
        assert_eq!(validated.timestamp, 1_764_259_200);
        assert_eq!(validated.nonce, 424242);
    }

    #[test]
    fn test_validate_attendance_tx_rejects_malicious_bundled_and_bad_sigs() {
        let device_sk = SigningKey::from_bytes(&[7u8; 32]);
        let device_pubkey = device_sk.verifying_key().to_bytes();
        let rogue_device_sk = SigningKey::from_bytes(&[77u8; 32]);
        let attendee_sk = SigningKey::from_bytes(&[4u8; 32]);
        let attendee = attendee_sk.verifying_key().to_bytes();
        let wrong_wallet_sk = SigningKey::from_bytes(&[44u8; 32]);

        let ts = 1_764_259_200i64;
        let nonce = 424242u64;
        let msg = build_attendance_message("d3p26", ts, nonce);
        let sig = device_sk.sign(msg.as_bytes()).to_bytes();

        let program_id = [2u8; 32];
        let other_program_id = [88u8; 32];
        let organizer_sk = SigningKey::from_bytes(&[3u8; 32]);
        let organizer = organizer_sk.verifying_key().to_bytes();
        let (event_pda, _) = derive_event_pda(&program_id, &organizer, "d3p26");
        let (other_event_pda, _) = derive_event_pda(&program_id, &organizer, "other");
        let (attendance_pda, _) = derive_attendance_pda(&program_id, &event_pda, &attendee);
        let (used_nonce_pda, _) = derive_used_nonce_pda(&program_id, &event_pda, nonce);

        let unsigned_tx = build_unsigned_attendance_tx(
            &program_id,
            &event_pda,
            &attendance_pda,
            &attendee,
            &device_pubkey,
            &sig,
            msg.as_bytes(),
            ts,
            nonce,
            &[9u8; 32],
        )
        .unwrap();
        let signed_tx = sign_single_signer_legacy_tx(&unsigned_tx, &attendee_sk);
        let tx_b64 = B64_STD.encode(&signed_tx);

        // Wrong program_id / wrong event_pda / wrong event_id / wrong device_pubkey must fail
        assert!(validate_attendance_tx(
            &tx_b64,
            &other_program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());
        assert!(validate_attendance_tx(
            &tx_b64,
            &program_id,
            &other_event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());
        assert!(validate_attendance_tx(
            &tx_b64,
            &program_id,
            &event_pda,
            "other-event",
            &device_pubkey
        )
        .is_err());
        assert!(validate_attendance_tx(
            &tx_b64,
            &program_id,
            &event_pda,
            "d3p26",
            &rogue_device_sk.verifying_key().to_bytes()
        )
        .is_err());

        // Signed with wrong wallet key must fail
        let bad_wallet_sig_tx = sign_single_signer_legacy_tx(&unsigned_tx, &wrong_wallet_sk);
        assert!(validate_attendance_tx(
            &B64_STD.encode(&bad_wallet_sig_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());

        // Versioned v0 transaction (bit 7 set on message header byte 0) must be rejected
        let mut v0_tx = signed_tx.clone();
        v0_tx[1 + 64] = 0x80;
        let err = validate_attendance_tx(
            &B64_STD.encode(&v0_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey,
        )
        .unwrap_err();
        assert!(err.contains("versioned"));

        // Truncated / malformed transaction must be rejected
        assert!(validate_attendance_tx(
            &B64_STD.encode(&signed_tx[..40]),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());

        // An initialize_event tx must NOT pass validate_attendance_tx
        let init_tx = sign_single_signer_legacy_tx(
            &build_unsigned_initialize_event_tx(
                &program_id,
                &organizer,
                "d3p26",
                &device_pubkey,
                &[9u8; 32],
            )
            .unwrap(),
            &organizer_sk,
        );
        assert!(validate_attendance_tx(
            &B64_STD.encode(&init_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());

        // Bundled extra non-ComputeBudget instruction (e.g. arbitrary System transfer) MUST be rejected
        let ed25519_id = decode_pubkey(ED25519_PROGRAM_ID_STR).unwrap();
        let sysvar_id = decode_pubkey(INSTRUCTIONS_SYSVAR_ID_STR).unwrap();
        let system_id = decode_pubkey(SYSTEM_PROGRAM_ID_STR).unwrap();
        let compute_budget_id = decode_pubkey(COMPUTE_BUDGET_PROGRAM_ID_STR).unwrap();

        let ed_ix_data = build_ed25519_ix_data(&device_pubkey, &sig, msg.as_bytes());
        let rec_ix_data = build_record_attendance_ix_data(ts, nonce);

        // Keys: 0=attendee, 1=event, 2=attendance, 3=used_nonce, 4=ed25519, 5=program, 6=sysvar, 7=system, 8=compute_budget
        let bundled_extra_tx = build_custom_signed_tx(
            &attendee_sk,
            &[event_pda, attendance_pda, used_nonce_pda],
            &[ed25519_id, program_id, sysvar_id, system_id, compute_budget_id],
            &[
                (4, vec![], ed_ix_data.clone()),
                (5, vec![1, 2, 3, 0, 6, 7], rec_ix_data.clone()),
                (7, vec![0, 1], vec![2, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0]), // sneaky SystemProgram ix
            ],
        );
        assert!(validate_attendance_tx(
            &B64_STD.encode(&bundled_extra_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());

        // 1 prepended ComputeBudget instruction MUST pass
        let cb1_tx = build_custom_signed_tx(
            &attendee_sk,
            &[event_pda, attendance_pda, used_nonce_pda],
            &[ed25519_id, program_id, sysvar_id, system_id, compute_budget_id],
            &[
                (8, vec![], vec![2, 0x20, 0x4e, 0, 0]), // SetComputeUnitLimit
                (4, vec![], ed_ix_data.clone()),
                (5, vec![1, 2, 3, 0, 6, 7], rec_ix_data.clone()),
            ],
        );
        validate_attendance_tx(
            &B64_STD.encode(&cb1_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey,
        )
        .unwrap();

        // 2 prepended ComputeBudget instructions MUST pass
        let cb2_tx = build_custom_signed_tx(
            &attendee_sk,
            &[event_pda, attendance_pda, used_nonce_pda],
            &[ed25519_id, program_id, sysvar_id, system_id, compute_budget_id],
            &[
                (8, vec![], vec![2, 0x20, 0x4e, 0, 0]),
                (8, vec![], vec![3, 1, 0, 0, 0, 0, 0, 0, 0]),
                (4, vec![], ed_ix_data.clone()),
                (5, vec![1, 2, 3, 0, 6, 7], rec_ix_data.clone()),
            ],
        );
        validate_attendance_tx(
            &B64_STD.encode(&cb2_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey,
        )
        .unwrap();

        // 3 ComputeBudget instructions MUST fail
        let cb3_tx = build_custom_signed_tx(
            &attendee_sk,
            &[event_pda, attendance_pda, used_nonce_pda],
            &[ed25519_id, program_id, sysvar_id, system_id, compute_budget_id],
            &[
                (8, vec![], vec![2, 0x20, 0x4e, 0, 0]),
                (8, vec![], vec![3, 1, 0, 0, 0, 0, 0, 0, 0]),
                (8, vec![], vec![3, 2, 0, 0, 0, 0, 0, 0, 0]),
                (4, vec![], ed_ix_data.clone()),
                (5, vec![1, 2, 3, 0, 6, 7], rec_ix_data.clone()),
            ],
        );
        assert!(validate_attendance_tx(
            &B64_STD.encode(&cb3_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());

        // ComputeBudget wedged BETWEEN Ed25519SigVerify and record_attendance breaks idx-1 adjacency -> MUST fail
        let cb_between_tx = build_custom_signed_tx(
            &attendee_sk,
            &[event_pda, attendance_pda, used_nonce_pda],
            &[ed25519_id, program_id, sysvar_id, system_id, compute_budget_id],
            &[
                (4, vec![], ed_ix_data.clone()),
                (8, vec![], vec![2, 0x20, 0x4e, 0, 0]),
                (5, vec![1, 2, 3, 0, 6, 7], rec_ix_data.clone()),
            ],
        );
        assert!(validate_attendance_tx(
            &B64_STD.encode(&cb_between_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());

        // Invalid hardware Ed25519 signature inside Ed25519SigVerify ix MUST fail locally
        let mut bad_ed_data = ed_ix_data;
        bad_ed_data[48] ^= 0xff; // corrupt first signature byte
        let bad_hw_sig_tx = build_custom_signed_tx(
            &attendee_sk,
            &[event_pda, attendance_pda, used_nonce_pda],
            &[ed25519_id, program_id, sysvar_id, system_id],
            &[
                (4, vec![], bad_ed_data),
                (5, vec![1, 2, 3, 0, 6, 7], rec_ix_data),
            ],
        );
        assert!(validate_attendance_tx(
            &B64_STD.encode(&bad_hw_sig_tx),
            &program_id,
            &event_pda,
            "d3p26",
            &device_pubkey
        )
        .is_err());
    }

    #[test]
    fn test_validate_initialize_event_tx() {
        let program_id = [2u8; 32];
        let organizer_sk = SigningKey::from_bytes(&[3u8; 32]);
        let organizer = organizer_sk.verifying_key().to_bytes();
        let wrong_organizer_sk = SigningKey::from_bytes(&[4u8; 32]);
        let wrong_organizer = wrong_organizer_sk.verifying_key().to_bytes();
        let device_pubkey = [5u8; 32];
        let (event_pda, _) = derive_event_pda(&program_id, &organizer, "sol2026");

        let unsigned_tx = build_unsigned_initialize_event_tx(
            &program_id,
            &organizer,
            "sol2026",
            &device_pubkey,
            &[9u8; 32],
        )
        .unwrap();

        // Unsigned tx must fail
        assert!(validate_initialize_event_tx(
            &B64_STD.encode(&unsigned_tx),
            &program_id,
            &event_pda,
            &organizer,
            "sol2026",
            &device_pubkey
        )
        .is_err());

        // Bad wallet signature must fail
        let bad_sig_tx = sign_single_signer_legacy_tx(&unsigned_tx, &wrong_organizer_sk);
        assert!(validate_initialize_event_tx(
            &B64_STD.encode(&bad_sig_tx),
            &program_id,
            &event_pda,
            &organizer,
            "sol2026",
            &device_pubkey
        )
        .is_err());

        // Properly signed tx passes
        let signed_tx = sign_single_signer_legacy_tx(&unsigned_tx, &organizer_sk);
        let tx_b64 = B64_STD.encode(&signed_tx);

        validate_initialize_event_tx(
            &tx_b64,
            &program_id,
            &event_pda,
            &organizer,
            "sol2026",
            &device_pubkey,
        )
        .unwrap();

        // Prepended ComputeBudget instructions pass
        let system_id = decode_pubkey(SYSTEM_PROGRAM_ID_STR).unwrap();
        let compute_budget_id = decode_pubkey(COMPUTE_BUDGET_PROGRAM_ID_STR).unwrap();
        let init_data = build_initialize_event_ix_data("sol2026", &device_pubkey);
        let cb_init_tx = build_custom_signed_tx(
            &organizer_sk,
            &[event_pda],
            &[program_id, system_id, compute_budget_id],
            &[
                (4, vec![], vec![2, 0x20, 0x4e, 0, 0]),
                (4, vec![], vec![3, 1, 0, 0, 0, 0, 0, 0, 0]),
                (2, vec![1, 0, 3], init_data.clone()),
            ],
        );
        validate_initialize_event_tx(
            &B64_STD.encode(&cb_init_tx),
            &program_id,
            &event_pda,
            &organizer,
            "sol2026",
            &device_pubkey,
        )
        .unwrap();

        // Extra non-budget instruction MUST fail
        let extra_ix_tx = build_custom_signed_tx(
            &organizer_sk,
            &[event_pda],
            &[program_id, system_id],
            &[
                (2, vec![1, 0, 3], init_data),
                (3, vec![0, 1], vec![2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
            ],
        );
        assert!(validate_initialize_event_tx(
            &B64_STD.encode(&extra_ix_tx),
            &program_id,
            &event_pda,
            &organizer,
            "sol2026",
            &device_pubkey
        )
        .is_err());

        // Wrong event_id / wrong organizer / wrong device_pubkey must fail
        assert!(validate_initialize_event_tx(
            &tx_b64,
            &program_id,
            &event_pda,
            &organizer,
            "other",
            &device_pubkey
        )
        .is_err());
        assert!(validate_initialize_event_tx(
            &tx_b64,
            &program_id,
            &event_pda,
            &wrong_organizer,
            "sol2026",
            &device_pubkey
        )
        .is_err());
        assert!(validate_initialize_event_tx(
            &tx_b64,
            &program_id,
            &event_pda,
            &organizer,
            "sol2026",
            &[99u8; 32]
        )
        .is_err());
    }

    #[test]
    fn test_build_and_validate_set_event_active_tx() {
        let program_id = [2u8; 32];
        let other_program_id = [88u8; 32];
        let organizer_sk = SigningKey::from_bytes(&[3u8; 32]);
        let organizer = organizer_sk.verifying_key().to_bytes();
        let wrong_organizer_sk = SigningKey::from_bytes(&[4u8; 32]);
        let wrong_organizer = wrong_organizer_sk.verifying_key().to_bytes();
        let (event_pda, _) = derive_event_pda(&program_id, &organizer, "sol2026");
        let (other_event_pda, _) = derive_event_pda(&program_id, &organizer, "other");

        let ix_false = build_set_event_active_ix_data(false);
        assert_eq!(ix_false.len(), 9);
        assert_eq!(&ix_false[..8], &anchor_discriminator("set_event_active"));
        assert_eq!(ix_false[8], 0);

        let ix_true = build_set_event_active_ix_data(true);
        assert_eq!(ix_true.len(), 9);
        assert_eq!(ix_true[8], 1);

        let unsigned_tx = build_unsigned_set_event_active_tx(
            &program_id,
            &organizer,
            &event_pda,
            false,
            &[9u8; 32],
        )
        .unwrap();
        let parsed = parse_legacy_transaction(&unsigned_tx).unwrap();
        assert_eq!(parsed.num_required_signatures, 1);
        assert_eq!(parsed.num_readonly_signed_accounts, 0);
        assert_eq!(parsed.num_readonly_unsigned_accounts, 1);
        assert_eq!(parsed.account_keys, vec![organizer, event_pda, program_id]);
        assert_eq!(parsed.instructions.len(), 1);
        assert_eq!(parsed.instructions[0].program_id_index, 2);
        assert_eq!(parsed.instructions[0].accounts, vec![1, 0]);
        assert_eq!(parsed.instructions[0].data, ix_false);

        // Unsigned tx fails signature check
        assert!(validate_set_event_active_tx(
            &B64_STD.encode(&unsigned_tx),
            &program_id,
            &event_pda,
            &organizer,
            false
        )
        .is_err());

        let signed_tx = sign_single_signer_legacy_tx(&unsigned_tx, &organizer_sk);
        let tx_b64 = B64_STD.encode(&signed_tx);

        // Valid signed tx passes
        validate_set_event_active_tx(&tx_b64, &program_id, &event_pda, &organizer, false).unwrap();

        // Prepended ComputeBudget ix passes
        let compute_budget_id = decode_pubkey(COMPUTE_BUDGET_PROGRAM_ID_STR).unwrap();
        let system_id = decode_pubkey(SYSTEM_PROGRAM_ID_STR).unwrap();
        let cb_set_tx = build_custom_signed_tx(
            &organizer_sk,
            &[event_pda],
            &[program_id, compute_budget_id],
            &[
                (3, vec![], vec![2, 0x20, 0x4e, 0, 0]),
                (2, vec![1, 0], ix_false.clone()),
            ],
        );
        validate_set_event_active_tx(
            &B64_STD.encode(&cb_set_tx),
            &program_id,
            &event_pda,
            &organizer,
            false,
        )
        .unwrap();

        // Extra bundled instruction fails
        let extra_set_tx = build_custom_signed_tx(
            &organizer_sk,
            &[event_pda],
            &[program_id, system_id],
            &[
                (2, vec![1, 0], ix_false),
                (3, vec![0, 1], vec![2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]),
            ],
        );
        assert!(validate_set_event_active_tx(
            &B64_STD.encode(&extra_set_tx),
            &program_id,
            &event_pda,
            &organizer,
            false
        )
        .is_err());

        // Wrong expected is_active flag must fail
        assert!(
            validate_set_event_active_tx(&tx_b64, &program_id, &event_pda, &organizer, true)
                .is_err()
        );

        // Wrong program_id must fail
        assert!(validate_set_event_active_tx(
            &tx_b64,
            &other_program_id,
            &event_pda,
            &organizer,
            false
        )
        .is_err());

        // Wrong event_pda must fail
        assert!(validate_set_event_active_tx(
            &tx_b64,
            &program_id,
            &other_event_pda,
            &organizer,
            false
        )
        .is_err());

        // Wrong organizer must fail
        assert!(validate_set_event_active_tx(
            &tx_b64,
            &program_id,
            &event_pda,
            &wrong_organizer,
            false
        )
        .is_err());

        // Tampered instruction bool byte must fail (both data & signature mismatch)
        let mut tampered_tx = signed_tx.clone();
        let last = tampered_tx.len() - 1;
        tampered_tx[last] = 1;
        assert!(validate_set_event_active_tx(
            &B64_STD.encode(&tampered_tx),
            &program_id,
            &event_pda,
            &organizer,
            false
        )
        .is_err());

        // Versioned v0 tx must fail
        let mut v0_tx = signed_tx.clone();
        v0_tx[1 + 64] = 0x80;
        assert!(validate_set_event_active_tx(
            &B64_STD.encode(&v0_tx),
            &program_id,
            &event_pda,
            &organizer,
            false
        )
        .is_err());
    }

    #[test]
    fn test_decode_event_account_and_attendance_record() {
        let event_pda = [10u8; 32];
        let organizer = [11u8; 32];
        let device_pubkey = [12u8; 32];
        let event_id = "d3p26-day2";

        let mut raw_event = Vec::new();
        raw_event.extend_from_slice(&EVENT_ACCOUNT_DISCRIMINATOR);
        raw_event.extend_from_slice(&organizer);
        raw_event.extend_from_slice(&device_pubkey);
        raw_event.extend_from_slice(&(event_id.len() as u32).to_le_bytes());
        raw_event.extend_from_slice(event_id.as_bytes());
        raw_event.extend_from_slice(&42u64.to_le_bytes());
        raw_event.push(1u8); // is_active = true
        raw_event.push(254u8); // bump

        let decoded_ev = decode_event_account(event_pda, &raw_event).unwrap();
        assert_eq!(decoded_ev.event_pda, event_pda);
        assert_eq!(decoded_ev.organizer, organizer);
        assert_eq!(decoded_ev.device_pubkey, device_pubkey);
        assert_eq!(decoded_ev.event_id, event_id);
        assert_eq!(decoded_ev.attendee_count, 42);
        assert!(decoded_ev.is_active);
        assert_eq!(decoded_ev.bump, 254);

        // Bad discriminator must fail
        let mut bad_ev = raw_event.clone();
        bad_ev[0] ^= 0xff;
        assert!(decode_event_account(event_pda, &bad_ev).is_err());

        // AttendanceRecord roundtrip
        let att_pda = [20u8; 32];
        let attendee = [21u8; 32];
        let mut raw_att = Vec::new();
        raw_att.extend_from_slice(&ATTENDANCE_RECORD_DISCRIMINATOR);
        raw_att.extend_from_slice(&event_pda);
        raw_att.extend_from_slice(&attendee);
        raw_att.extend_from_slice(&1_764_259_555i64.to_le_bytes());
        raw_att.extend_from_slice(&9_007_199_254_740_999u64.to_le_bytes());
        raw_att.push(251u8);

        let decoded_att = decode_attendance_record(att_pda, &raw_att).unwrap();
        assert_eq!(decoded_att.attendance_pda, att_pda);
        assert_eq!(decoded_att.event, event_pda);
        assert_eq!(decoded_att.attendee, attendee);
        assert_eq!(decoded_att.checked_in_at, 1_764_259_555);
        assert_eq!(decoded_att.nonce, 9_007_199_254_740_999);
        assert_eq!(decoded_att.bump, 251);

        // Truncated record must fail
        assert!(decode_attendance_record(att_pda, &raw_att[..88]).is_err());
    }

    #[test]
    fn test_ed25519_ix_data_offsets() {
        let pubkey = [1u8; 32];
        let sig = [2u8; 64];
        let msg = b"d3p26:1764259200:12345";
        let ix = build_ed25519_ix_data(&pubkey, &sig, msg);
        assert_eq!(ix[0], 1);
        assert_eq!(ix[1], 0);
        assert_eq!(u16::from_le_bytes([ix[2], ix[3]]), 48); // sig offset
        assert_eq!(u16::from_le_bytes([ix[4], ix[5]]), u16::MAX);
        assert_eq!(u16::from_le_bytes([ix[6], ix[7]]), 16); // pubkey offset
        assert_eq!(u16::from_le_bytes([ix[8], ix[9]]), u16::MAX);
        assert_eq!(u16::from_le_bytes([ix[10], ix[11]]), 112); // msg offset
        assert_eq!(u16::from_le_bytes([ix[12], ix[13]]), msg.len() as u16);
        assert_eq!(u16::from_le_bytes([ix[14], ix[15]]), u16::MAX);
        assert_eq!(&ix[16..48], &pubkey);
        assert_eq!(&ix[48..112], &sig);
        assert_eq!(&ix[112..], msg);
    }

    #[test]
    fn test_short_pubkey() {
        assert_eq!(short_pubkey("7xK9abcde1234567890xyz3mP9"), "7xK9..3mP9");
    }
}
