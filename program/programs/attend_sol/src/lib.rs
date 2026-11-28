use anchor_lang::prelude::*;
use solana_instructions_sysvar as sysvar_instructions;

pub mod ed25519;
pub mod errors;
pub mod state;

use crate::ed25519::verify_preceding_ed25519_ix;
use crate::errors::AttendSolError;
use crate::state::{AttendanceRecord, AttendanceRecorded, EventAccount, UsedNonce};

// Placeholder ID; synced with `anchor keys sync` before building and deploying.
declare_id!("9DSZQZrQx1BgypkQk6sdDtJzCgdjwpxr8PVzZMePwWv7");

/// Maximum allowed clock skew in seconds if ESP32 SNTP is slightly ahead of cluster time.
pub const MAX_FUTURE_SKEW_SECS: i64 = 5;
/// Maximum allowed QR age in seconds (30s rotation interval + 15s grace window).
pub const MAX_QR_AGE_SECS: i64 = 45;

#[program]
pub mod attend_sol {
    use super::*;

    /// Registers a new physical attendance event and binds it to an authorized
    /// ESP32-S3 hardware Ed25519 public key.
    pub fn initialize_event(
        ctx: Context<InitializeEvent>,
        event_id: String,
        device_pubkey: [u8; 32],
    ) -> Result<()> {
        require!(
            !event_id.is_empty()
                && event_id.len() <= 32
                && event_id.bytes().all(|b| b.is_ascii_graphic() && b != b':'),
            AttendSolError::InvalidEventId
        );

        let event = &mut ctx.accounts.event;
        event.organizer = ctx.accounts.organizer.key();
        event.device_pubkey = device_pubkey;
        event.event_id = event_id;
        event.attendee_count = 0;
        event.is_active = true;
        event.bump = ctx.bumps.event;

        Ok(())
    }

    /// Allows the event organizer to pause or resume check-ins for an event.
    pub fn set_event_active(ctx: Context<SetEventActive>, is_active: bool) -> Result<()> {
        ctx.accounts.event.is_active = is_active;
        Ok(())
    }

    /// Records a single immutable Proof-of-Physical-Attendance PDA for `attendee`.
    /// Requires:
    /// 1. Preceding native `ed25519_program` instruction verifying the ESP32-S3 signature
    ///    over `"{event_id}:{timestamp}:{nonce}"`.
    /// 2. `timestamp` within `-5..=45` seconds of Solana cluster `Clock`.
    /// 3. Attendee wallet signature (`attendee: Signer`).
    /// Duplicate check-ins are prevented by the unique `AttendanceRecord` PDA seeds.
    pub fn record_attendance(
        ctx: Context<RecordAttendance>,
        timestamp: i64,
        nonce: u64,
    ) -> Result<()> {
        let event = &mut ctx.accounts.event;
        require!(event.is_active, AttendSolError::EventInactive);

        let now = Clock::get()?.unix_timestamp;
        let age = now
            .checked_sub(timestamp)
            .ok_or(AttendSolError::MathOverflow)?;
        require!(age >= -MAX_FUTURE_SKEW_SECS, AttendSolError::TimestampInFuture);
        require!(age <= MAX_QR_AGE_SECS, AttendSolError::QrExpired);

        let expected_message = format!("{}:{}:{}", event.event_id, timestamp, nonce);
        verify_preceding_ed25519_ix(
            &ctx.accounts.instructions_sysvar.to_account_info(),
            &event.device_pubkey,
            expected_message.as_bytes(),
        )?;

        let attendance = &mut ctx.accounts.attendance;
        attendance.event = event.key();
        attendance.attendee = ctx.accounts.attendee.key();
        attendance.checked_in_at = now;
        attendance.nonce = nonce;
        attendance.bump = ctx.bumps.attendance;

        let used_nonce = &mut ctx.accounts.used_nonce;
        used_nonce.expires_at = timestamp
            .checked_add(MAX_QR_AGE_SECS + MAX_FUTURE_SKEW_SECS)
            .ok_or(AttendSolError::MathOverflow)?;
        used_nonce.bump = ctx.bumps.used_nonce;

        event.attendee_count = event
            .attendee_count
            .checked_add(1)
            .ok_or(AttendSolError::MathOverflow)?;

        emit!(AttendanceRecorded {
            event: event.key(),
            attendee: attendance.attendee,
            event_id: event.event_id.clone(),
            checked_in_at: now,
            nonce,
            attendee_count: event.attendee_count,
        });

        Ok(())
    }

    /// Closes an expired `UsedNonce` PDA after its QR validity window has elapsed,
    /// returning its rent lamports to `recipient`.
    pub fn close_expired_nonce(ctx: Context<CloseExpiredNonce>, nonce: u64) -> Result<()> {
        let _ = nonce;
        let now = Clock::get()?.unix_timestamp;
        require!(
            now > ctx.accounts.used_nonce.expires_at,
            AttendSolError::NonceNotExpired
        );
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(event_id: String)]
pub struct InitializeEvent<'info> {
    #[account(
        init,
        payer = organizer,
        space = 8 + EventAccount::INIT_SPACE,
        seeds = [b"event", organizer.key().as_ref(), event_id.as_bytes()],
        bump
    )]
    pub event: Account<'info, EventAccount>,
    #[account(mut)]
    pub organizer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct SetEventActive<'info> {
    #[account(
        mut,
        has_one = organizer,
        seeds = [b"event", organizer.key().as_ref(), event.event_id.as_bytes()],
        bump = event.bump
    )]
    pub event: Account<'info, EventAccount>,
    pub organizer: Signer<'info>,
}

#[derive(Accounts)]
#[instruction(timestamp: i64, nonce: u64)]
pub struct RecordAttendance<'info> {
    #[account(
        mut,
        seeds = [b"event", event.organizer.as_ref(), event.event_id.as_bytes()],
        bump = event.bump
    )]
    pub event: Account<'info, EventAccount>,
    #[account(
        init,
        payer = attendee,
        space = 8 + AttendanceRecord::INIT_SPACE,
        seeds = [b"attendance", event.key().as_ref(), attendee.key().as_ref()],
        bump
    )]
    pub attendance: Account<'info, AttendanceRecord>,
    #[account(
        init,
        payer = attendee,
        space = 8 + UsedNonce::INIT_SPACE,
        seeds = [b"nonce", event.key().as_ref(), &nonce.to_le_bytes()],
        bump
    )]
    pub used_nonce: Account<'info, UsedNonce>,
    #[account(mut)]
    pub attendee: Signer<'info>,
    /// CHECK: Verified via address constraint to be the Solana Instructions sysvar.
    #[account(address = sysvar_instructions::ID)]
    pub instructions_sysvar: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(nonce: u64)]
pub struct CloseExpiredNonce<'info> {
    #[account(
        seeds = [b"event", event.organizer.as_ref(), event.event_id.as_bytes()],
        bump = event.bump
    )]
    pub event: Account<'info, EventAccount>,
    #[account(
        mut,
        seeds = [b"nonce", event.key().as_ref(), &nonce.to_le_bytes()],
        bump = used_nonce.bump,
        close = recipient
    )]
    pub used_nonce: Account<'info, UsedNonce>,
    #[account(mut)]
    pub recipient: Signer<'info>,
}
