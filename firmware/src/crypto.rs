use anyhow::{anyhow, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};

pub struct DeviceSigner {
    signing_key: SigningKey,
}

impl DeviceSigner {
    /// Load the 32-byte Ed25519 private seed from a 64-char hex string.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self> {
        let trimmed = seed_hex.trim();
        if trimmed.len() != 64 {
            return Err(anyhow!(
                "device_seed_hex must be 64 hex characters (32 bytes), got {}",
                trimmed.len()
            ));
        }
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
                .map_err(|e| anyhow!("invalid hex in device_seed_hex: {e}"))?;
        }
        Ok(Self {
            signing_key: SigningKey::from_bytes(&seed),
        })
    }

    pub fn pubkey_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn pubkey_base58(&self) -> String {
        bs58::encode(self.pubkey_bytes()).into_string()
    }

    pub fn pubkey_hex(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.pubkey_bytes() {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Sign the canonical attendance payload `"{event_id}:{timestamp}:{nonce}"`
    /// and return the 64-byte signature encoded as paddingless Base64url (86 chars).
    pub fn sign_attendance_b64url(&self, event_id: &str, timestamp: i64, nonce: u64) -> String {
        let message = format!("{event_id}:{timestamp}:{nonce}");
        let sig = self.signing_key.sign(message.as_bytes());
        B64_URL.encode(sig.to_bytes())
    }
}

/// Generate a 10-digit hardware random nonce (0..10_000_000_000) using ESP32-S3 TRNG.
/// Kept compact (<=10 decimal digits) to keep the QR code density low and easy to scan.
pub fn random_nonce() -> u64 {
    let mut buf = [0u8; 8];
    unsafe {
        esp_idf_svc::sys::esp_fill_random(buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len());
    }
    let raw = u64::from_le_bytes(buf);
    1_000_000_000 + (raw % 9_000_000_000)
}
