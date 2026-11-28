use anchor_lang::prelude::*;

#[account]
#[derive(InitSpace)]
pub struct EventAccount {
    pub organizer: Pubkey,
    pub device_pubkey: [u8; 32],
    #[max_len(32)]
    pub event_id: String,
    pub attendee_count: u64,
    pub is_active: bool,
    pub bump: u8,
}

#[account]
#[derive(InitSpace)]
pub struct AttendanceRecord {
    pub event: Pubkey,
    pub attendee: Pubkey,
    pub checked_in_at: i64,
    pub nonce: u64,
    pub bump: u8,
}

#[account]
#[derive(InitSpace)]
pub struct UsedNonce {
    pub expires_at: i64,
    pub bump: u8,
}

#[event]
pub struct AttendanceRecorded {
    pub event: Pubkey,
    pub attendee: Pubkey,
    pub event_id: String,
    pub checked_in_at: i64,
    pub nonce: u64,
    pub attendee_count: u64,
}
