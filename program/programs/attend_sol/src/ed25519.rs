use anchor_lang::prelude::*;
use solana_instructions_sysvar::{load_current_index_checked, load_instruction_at_checked};
use solana_sdk_ids::ed25519_program;

use crate::errors::AttendSolError;

const ED25519_HEADER_LEN: usize = 16;
const PUBKEY_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;

fn read_u16_le(data: &[u8], offset: usize) -> Result<u16> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .ok_or(AttendSolError::InvalidEd25519Instruction)?
        .try_into()
        .map_err(|_| AttendSolError::InvalidEd25519Instruction)?;
    Ok(u16::from_le_bytes(bytes))
}

/// Inspects the immediately preceding instruction in the transaction via the
/// `Instructions` sysvar and verifies that:
/// 1. It invoked Solana's native `ed25519_program` precompile.
/// 2. It verified exactly 1 inline signature (`*_instruction_index == u16::MAX`).
/// 3. The verified public key equals `expected_device_pubkey`.
/// 4. The verified message bytes equal `expected_message`.
pub fn verify_preceding_ed25519_ix(
    instructions_sysvar: &AccountInfo,
    expected_device_pubkey: &[u8; 32],
    expected_message: &[u8],
) -> Result<()> {
    let current_idx = load_current_index_checked(instructions_sysvar)
        .map_err(|_| AttendSolError::MissingEd25519Instruction)?;
    require!(current_idx >= 1, AttendSolError::MissingEd25519Instruction);

    let prev_ix = load_instruction_at_checked((current_idx - 1) as usize, instructions_sysvar)
        .map_err(|_| AttendSolError::MissingEd25519Instruction)?;

    require!(
        prev_ix.program_id == ed25519_program::ID && prev_ix.accounts.is_empty(),
        AttendSolError::MissingEd25519Instruction
    );

    let data = prev_ix.data.as_slice();
    require!(
        data.len() >= ED25519_HEADER_LEN,
        AttendSolError::InvalidEd25519Instruction
    );

    let num_signatures = data[0];
    let padding = data[1];
    require!(
        num_signatures == 1 && padding == 0,
        AttendSolError::InvalidEd25519Instruction
    );

    // Ed25519SignatureOffsets layout (14 bytes starting at byte 2):
    // [2..4]   signature_offset
    // [4..6]   signature_instruction_index
    // [6..8]   public_key_offset
    // [8..10]  public_key_instruction_index
    // [10..12] message_data_offset
    // [12..14] message_data_size
    // [14..16] message_instruction_index
    let sig_offset = read_u16_le(data, 2)? as usize;
    let sig_ix_idx = read_u16_le(data, 4)?;
    let pubkey_offset = read_u16_le(data, 6)? as usize;
    let pubkey_ix_idx = read_u16_le(data, 8)?;
    let msg_offset = read_u16_le(data, 10)? as usize;
    let msg_size = read_u16_le(data, 12)? as usize;
    let msg_ix_idx = read_u16_le(data, 14)?;

    // Reject cross-instruction offset indirection so all verified fields live inline.
    require!(
        sig_ix_idx == u16::MAX && pubkey_ix_idx == u16::MAX && msg_ix_idx == u16::MAX,
        AttendSolError::InvalidEd25519Instruction
    );

    // Bounds-check signature slice (the runtime already verified the signature bytes).
    require!(
        sig_offset
            .checked_add(SIGNATURE_LEN)
            .is_some_and(|end| end <= data.len()),
        AttendSolError::InvalidEd25519Instruction
    );

    let pubkey_slice = data
        .get(pubkey_offset..pubkey_offset.saturating_add(PUBKEY_LEN))
        .ok_or(AttendSolError::InvalidEd25519Instruction)?;
    require!(
        pubkey_slice == expected_device_pubkey,
        AttendSolError::UnauthorizedDevice
    );

    let msg_slice = data
        .get(msg_offset..msg_offset.saturating_add(msg_size))
        .ok_or(AttendSolError::InvalidEd25519Instruction)?;
    require!(
        msg_slice == expected_message,
        AttendSolError::MessageMismatch
    );

    Ok(())
}
