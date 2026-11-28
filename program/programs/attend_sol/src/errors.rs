use anchor_lang::prelude::*;

#[error_code]
pub enum AttendSolError {
    #[msg("Event ID must be 1..=32 printable ASCII characters without ':'")]
    InvalidEventId,
    #[msg("This event is no longer active")]
    EventInactive,
    #[msg("QR timestamp is too far in the future")]
    TimestampInFuture,
    #[msg("QR code has expired (older than 45 seconds)")]
    QrExpired,
    #[msg("Missing preceding native Ed25519 verification instruction")]
    MissingEd25519Instruction,
    #[msg("Malformed Ed25519 instruction header or non-inline offsets")]
    InvalidEd25519Instruction,
    #[msg("Ed25519 signer does not match authorized ESP32-S3 device pubkey")]
    UnauthorizedDevice,
    #[msg("Ed25519 signed message does not match expected event:timestamp:nonce")]
    MessageMismatch,
    #[msg("Attendee count overflow")]
    MathOverflow,
    #[msg("Nonce has not expired yet and cannot be closed")]
    NonceNotExpired,
}
