use {
    anchor_lang::{
        prelude::Pubkey,
        solana_program::{instruction::Instruction, system_program},
        AccountDeserialize, InstructionData, ToAccountMetas,
    },
    ed25519_dalek::{Signer as DalekSigner, SigningKey},
    litesvm::LiteSVM,
    solana_clock::Clock,
    solana_instructions_sysvar as sysvar_instructions,
    solana_keypair::Keypair,
    solana_message::{Message, VersionedMessage},
    solana_sdk_ids::{compute_budget, ed25519_program},
    solana_signer::Signer,
    solana_transaction::versioned::VersionedTransaction,
};

/// Exact same inline Ed25519 instruction layout constructed by `server/src/solana.rs`.
fn build_ed25519_inline_ix(signing_key: &SigningKey, message: &[u8]) -> Instruction {
    let pubkey = signing_key.verifying_key().to_bytes();
    let signature = signing_key.sign(message).to_bytes();

    let pubkey_offset: u16 = 16;
    let sig_offset: u16 = 48;
    let msg_offset: u16 = 112;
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
    data.extend_from_slice(&pubkey);
    data.extend_from_slice(&signature);
    data.extend_from_slice(message);

    Instruction {
        program_id: ed25519_program::ID,
        accounts: vec![],
        data,
    }
}

fn setup_svm_with_clock(unix_ts: i64) -> (LiteSVM, Pubkey) {
    let program_id = attend_sol::id();
    let mut svm = LiteSVM::new();
    let bytes = include_bytes!(concat!(
        env!("CARGO_TARGET_TMPDIR"),
        "/../deploy/attend_sol.so"
    ));
    svm.add_program(program_id, bytes).unwrap();

    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = unix_ts;
    svm.set_sysvar(&clock);

    (svm, program_id)
}

fn derive_event_pda(program_id: &Pubkey, organizer: &Pubkey, event_id: &str) -> Pubkey {
    Pubkey::find_program_address(
        &[b"event", organizer.as_ref(), event_id.as_bytes()],
        program_id,
    )
    .0
}

fn derive_attendance_pda(program_id: &Pubkey, event: &Pubkey, attendee: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"attendance", event.as_ref(), attendee.as_ref()], program_id).0
}

fn derive_used_nonce_pda(program_id: &Pubkey, event: &Pubkey, nonce: u64) -> Pubkey {
    Pubkey::find_program_address(
        &[b"nonce", event.as_ref(), &nonce.to_le_bytes()],
        program_id,
    )
    .0
}

fn build_set_compute_unit_limit_ix(units: u32) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(2u8); // ComputeBudgetInstruction::SetComputeUnitLimit
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: compute_budget::ID,
        accounts: vec![],
        data,
    }
}

fn send_ixs(
    svm: &mut LiteSVM,
    ixs: &[Instruction],
    payer: &Keypair,
) -> Result<(), String> {
    let blockhash = svm.latest_blockhash();
    let msg = Message::new_with_blockhash(ixs, Some(&payer.pubkey()), &blockhash);
    let tx = VersionedTransaction::try_new(VersionedMessage::Legacy(msg), &[payer]).unwrap();
    svm.send_transaction(tx)
        .map(|_| ())
        .map_err(|e| format!("{e:?}"))
}

#[test]
fn test_full_attendance_lifecycle_and_security_guards() {
    let now: i64 = 1_764_259_200;
    let (mut svm, program_id) = setup_svm_with_clock(now);

    let organizer = Keypair::new();
    svm.airdrop(&organizer.pubkey(), 5_000_000_000).unwrap();

    // Simulated ESP32-S3 hardware Ed25519 key + rogue key
    let esp_key = SigningKey::from_bytes(&[0x11; 32]);
    let esp_pubkey = esp_key.verifying_key().to_bytes();
    let rogue_key = SigningKey::from_bytes(&[0x22; 32]);

    let event_id = "d3p26".to_string();
    let event_pda = derive_event_pda(&program_id, &organizer.pubkey(), &event_id);

    // 1. Initialize event
    let init_ix = Instruction::new_with_bytes(
        program_id,
        &attend_sol::instruction::InitializeEvent {
            event_id: event_id.clone(),
            device_pubkey: esp_pubkey,
        }
        .data(),
        attend_sol::accounts::InitializeEvent {
            event: event_pda,
            organizer: organizer.pubkey(),
            system_program: system_program::ID,
        }
        .to_account_metas(None),
    );
    send_ixs(&mut svm, &[init_ix], &organizer).expect("initialize_event should succeed");

    let event_acc_raw = svm.get_account(&event_pda).unwrap();
    let mut data: &[u8] = &event_acc_raw.data;
    let event_state = attend_sol::state::EventAccount::try_deserialize(&mut data).unwrap();
    assert_eq!(event_state.organizer, organizer.pubkey());
    assert_eq!(event_state.device_pubkey, esp_pubkey);
    assert_eq!(event_state.event_id, event_id);
    assert_eq!(event_state.attendee_count, 0);
    assert!(event_state.is_active);

    // Helper to build record_attendance ix
    let make_record_ix = |attendee: &Pubkey, ts: i64, nonce: u64| {
        let attendance_pda = derive_attendance_pda(&program_id, &event_pda, attendee);
        let used_nonce_pda = derive_used_nonce_pda(&program_id, &event_pda, nonce);
        Instruction::new_with_bytes(
            program_id,
            &attend_sol::instruction::RecordAttendance {
                timestamp: ts,
                nonce,
            }
            .data(),
            attend_sol::accounts::RecordAttendance {
                event: event_pda,
                attendance: attendance_pda,
                used_nonce: used_nonce_pda,
                attendee: *attendee,
                instructions_sysvar: sysvar_instructions::ID,
                system_program: system_program::ID,
            }
            .to_account_metas(None),
        )
    };

    // 2. Valid check-in with ESP32-S3 Ed25519 signature + fresh timestamp (10s old)
    let attendee1 = Keypair::new();
    svm.airdrop(&attendee1.pubkey(), 2_000_000_000).unwrap();
    let ts1 = now - 10;
    let nonce1: u64 = 4_829_104_829;
    let msg1 = format!("{event_id}:{ts1}:{nonce1}");
    let ed_ix1 = build_ed25519_inline_ix(&esp_key, msg1.as_bytes());
    let rec_ix1 = make_record_ix(&attendee1.pubkey(), ts1, nonce1);
    send_ixs(&mut svm, &[ed_ix1, rec_ix1], &attendee1).expect("valid check-in should succeed");

    let event_acc_raw = svm.get_account(&event_pda).unwrap();
    let mut data: &[u8] = &event_acc_raw.data;
    let event_state = attend_sol::state::EventAccount::try_deserialize(&mut data).unwrap();
    assert_eq!(event_state.attendee_count, 1);

    let att1_pda = derive_attendance_pda(&program_id, &event_pda, &attendee1.pubkey());
    let att1_raw = svm.get_account(&att1_pda).unwrap();
    let mut att1_data: &[u8] = &att1_raw.data;
    let att1 = attend_sol::state::AttendanceRecord::try_deserialize(&mut att1_data).unwrap();
    assert_eq!(att1.event, event_pda);
    assert_eq!(att1.attendee, attendee1.pubkey());
    assert_eq!(att1.checked_in_at, now);
    assert_eq!(att1.nonce, nonce1);

    // 3. Duplicate check-in by attendee1 must fail (PDA collision)
    let nonce_dup: u64 = nonce1 + 1;
    let msg_dup = format!("{event_id}:{ts1}:{nonce_dup}");
    let ed_dup = build_ed25519_inline_ix(&esp_key, msg_dup.as_bytes());
    let rec_dup = make_record_ix(&attendee1.pubkey(), ts1, nonce_dup);
    assert!(
        send_ixs(&mut svm, &[ed_dup, rec_dup], &attendee1).is_err(),
        "duplicate check-in must be rejected"
    );

    // 4. Unauthorized hardware device keypair must fail
    let attendee2 = Keypair::new();
    svm.airdrop(&attendee2.pubkey(), 2_000_000_000).unwrap();
    let msg_rogue = format!("{event_id}:{now}:2222222222");
    let ed_rogue = build_ed25519_inline_ix(&rogue_key, msg_rogue.as_bytes());
    let rec_rogue = make_record_ix(&attendee2.pubkey(), now, 2_222_222_222);
    assert!(
        send_ixs(&mut svm, &[ed_rogue, rec_rogue], &attendee2).is_err(),
        "rogue device signature must be rejected"
    );

    // 5. Tampered message (different nonce signed vs passed to record_attendance) must fail
    let msg_tampered = format!("{event_id}:{now}:9999999999");
    let ed_tampered = build_ed25519_inline_ix(&esp_key, msg_tampered.as_bytes());
    let rec_tampered = make_record_ix(&attendee2.pubkey(), now, 3_333_333_333);
    assert!(
        send_ixs(&mut svm, &[ed_tampered, rec_tampered], &attendee2).is_err(),
        "mismatched message must be rejected"
    );

    // 6. Expired QR (>45s old) must fail
    let stale_ts = now - 60;
    let msg_stale = format!("{event_id}:{stale_ts}:4444444444");
    let ed_stale = build_ed25519_inline_ix(&esp_key, msg_stale.as_bytes());
    let rec_stale = make_record_ix(&attendee2.pubkey(), stale_ts, 4_444_444_444);
    assert!(
        send_ixs(&mut svm, &[ed_stale, rec_stale], &attendee2).is_err(),
        "expired QR must be rejected"
    );

    // 7. Missing Ed25519 instruction must fail
    let rec_no_ed = make_record_ix(&attendee2.pubkey(), now, 5_555_555_555);
    assert!(
        send_ixs(&mut svm, &[rec_no_ed], &attendee2).is_err(),
        "missing Ed25519 ix must be rejected"
    );

    // 8. Non-inline Ed25519 offset indirection (e.g., sig_ix_idx != u16::MAX) must fail
    let mut forged_ed_ix = build_ed25519_inline_ix(&esp_key, msg_tampered.as_bytes());
    // Set signature_instruction_index (bytes [4..6]) to 0 instead of u16::MAX
    forged_ed_ix.data[4] = 0;
    forged_ed_ix.data[5] = 0;
    let rec_forged = make_record_ix(&attendee2.pubkey(), now, 7_777_777_777);
    assert!(
        send_ixs(&mut svm, &[forged_ed_ix, rec_forged], &attendee2).is_err(),
        "non-inline Ed25519 offset indirection must be rejected"
    );

    // 9. Organizer closes event -> subsequent valid check-in must fail
    let close_ix = Instruction::new_with_bytes(
        program_id,
        &attend_sol::instruction::SetEventActive { is_active: false }.data(),
        attend_sol::accounts::SetEventActive {
            event: event_pda,
            organizer: organizer.pubkey(),
        }
        .to_account_metas(None),
    );
    send_ixs(&mut svm, &[close_ix], &organizer).expect("set_event_active(false) should succeed");

    let msg_closed = format!("{event_id}:{now}:6666666666");
    let ed_closed = build_ed25519_inline_ix(&esp_key, msg_closed.as_bytes());
    let rec_closed = make_record_ix(&attendee2.pubkey(), now, 6_666_666_666);
    assert!(
        send_ixs(&mut svm, &[ed_closed, rec_closed], &attendee2).is_err(),
        "inactive event check-in must be rejected"
    );
}

fn setup_initialized_event(
    unix_ts: i64,
    event_id: &str,
) -> (LiteSVM, Pubkey, Keypair, SigningKey, Pubkey) {
    let (mut svm, program_id) = setup_svm_with_clock(unix_ts);
    let organizer = Keypair::new();
    svm.airdrop(&organizer.pubkey(), 5_000_000_000).unwrap();

    let esp_key = SigningKey::from_bytes(&[0x33; 32]);
    let esp_pubkey = esp_key.verifying_key().to_bytes();
    let event_pda = derive_event_pda(&program_id, &organizer.pubkey(), event_id);

    let init_ix = Instruction::new_with_bytes(
        program_id,
        &attend_sol::instruction::InitializeEvent {
            event_id: event_id.to_string(),
            device_pubkey: esp_pubkey,
        }
        .data(),
        attend_sol::accounts::InitializeEvent {
            event: event_pda,
            organizer: organizer.pubkey(),
            system_program: system_program::ID,
        }
        .to_account_metas(None),
    );
    send_ixs(&mut svm, &[init_ix], &organizer).expect("initialize_event should succeed");

    (svm, program_id, organizer, esp_key, event_pda)
}

fn build_record_ix(
    program_id: &Pubkey,
    event_pda: &Pubkey,
    attendee: &Pubkey,
    timestamp: i64,
    nonce: u64,
) -> Instruction {
    let attendance_pda = derive_attendance_pda(program_id, event_pda, attendee);
    let used_nonce_pda = derive_used_nonce_pda(program_id, event_pda, nonce);
    Instruction::new_with_bytes(
        *program_id,
        &attend_sol::instruction::RecordAttendance { timestamp, nonce }.data(),
        attend_sol::accounts::RecordAttendance {
            event: *event_pda,
            attendance: attendance_pda,
            used_nonce: used_nonce_pda,
            attendee: *attendee,
            instructions_sysvar: sysvar_instructions::ID,
            system_program: system_program::ID,
        }
        .to_account_metas(None),
    )
}

fn build_close_nonce_ix(
    program_id: &Pubkey,
    event_pda: &Pubkey,
    recipient: &Pubkey,
    nonce: u64,
) -> Instruction {
    let used_nonce_pda = derive_used_nonce_pda(program_id, event_pda, nonce);
    Instruction::new_with_bytes(
        *program_id,
        &attend_sol::instruction::CloseExpiredNonce { nonce }.data(),
        attend_sol::accounts::CloseExpiredNonce {
            event: *event_pda,
            used_nonce: used_nonce_pda,
            recipient: *recipient,
        }
        .to_account_metas(None),
    )
}

#[test]
fn test_second_wallet_cannot_reuse_nonce_within_window() {
    let now: i64 = 1_764_259_200;
    let event_id = "nonce-replay";
    let (mut svm, program_id, _organizer, esp_key, event_pda) =
        setup_initialized_event(now, event_id);

    let attendee1 = Keypair::new();
    let attendee2 = Keypair::new();
    svm.airdrop(&attendee1.pubkey(), 2_000_000_000).unwrap();
    svm.airdrop(&attendee2.pubkey(), 2_000_000_000).unwrap();

    let ts = now - 10;
    let nonce: u64 = 98_765_432_100;
    let msg = format!("{event_id}:{ts}:{nonce}");

    // First wallet succeeds
    let ed_ix1 = build_ed25519_inline_ix(&esp_key, msg.as_bytes());
    let rec_ix1 = build_record_ix(&program_id, &event_pda, &attendee1.pubkey(), ts, nonce);
    send_ixs(&mut svm, &[ed_ix1, rec_ix1], &attendee1)
        .expect("first wallet check-in with fresh nonce should succeed");

    // Verify UsedNonce PDA state
    let used_nonce_pda = derive_used_nonce_pda(&program_id, &event_pda, nonce);
    let nonce_raw = svm
        .get_account(&used_nonce_pda)
        .expect("UsedNonce PDA must exist after check-in");
    let mut nonce_data: &[u8] = &nonce_raw.data;
    let used_nonce = attend_sol::state::UsedNonce::try_deserialize(&mut nonce_data).unwrap();
    assert_eq!(
        used_nonce.expires_at,
        ts + attend_sol::MAX_QR_AGE_SECS + attend_sol::MAX_FUTURE_SKEW_SECS
    );

    // Second distinct wallet attempts to reuse exact same (event, timestamp, nonce) within 45s
    let ed_ix2 = build_ed25519_inline_ix(&esp_key, msg.as_bytes());
    let rec_ix2 = build_record_ix(&program_id, &event_pda, &attendee2.pubkey(), ts, nonce);
    assert!(
        send_ixs(&mut svm, &[ed_ix2, rec_ix2], &attendee2).is_err(),
        "second distinct wallet reusing the same nonce within 45s must fail on-chain"
    );

    // Confirm atomic rollback: attendee_count stays 1 and attendee2 has no AttendanceRecord
    let event_raw = svm.get_account(&event_pda).unwrap();
    let mut event_data: &[u8] = &event_raw.data;
    let event_state = attend_sol::state::EventAccount::try_deserialize(&mut event_data).unwrap();
    assert_eq!(event_state.attendee_count, 1);

    let att2_pda = derive_attendance_pda(&program_id, &event_pda, &attendee2.pubkey());
    assert!(
        svm.get_account(&att2_pda).is_none(),
        "attendee2 must not have an AttendanceRecord PDA"
    );
}

#[test]
fn test_timestamp_in_future_rejected() {
    let now: i64 = 1_764_259_200;
    let event_id = "future-ts";
    let (mut svm, program_id, _organizer, esp_key, event_pda) =
        setup_initialized_event(now, event_id);

    let attendee = Keypair::new();
    svm.airdrop(&attendee.pubkey(), 2_000_000_000).unwrap();

    // now + 10 exceeds MAX_FUTURE_SKEW_SECS (5)
    let future_ts = now + 10;
    let nonce: u64 = 11_223_344_556;
    let msg = format!("{event_id}:{future_ts}:{nonce}");
    let ed_ix = build_ed25519_inline_ix(&esp_key, msg.as_bytes());
    let rec_ix = build_record_ix(&program_id, &event_pda, &attendee.pubkey(), future_ts, nonce);

    let err = send_ixs(&mut svm, &[ed_ix, rec_ix], &attendee)
        .expect_err("QR timestamp 10s in the future must fail with TimestampInFuture");
    assert!(
        err.contains("Custom(6002)"),
        "expected TimestampInFuture (Custom(6002)), got: {err}"
    );
}

#[test]
fn test_close_expired_nonce_lifecycle() {
    let now: i64 = 1_764_259_200;
    let event_id = "close-nonce";
    let (mut svm, program_id, organizer, esp_key, event_pda) =
        setup_initialized_event(now, event_id);

    let attendee1 = Keypair::new();
    let attendee2 = Keypair::new();
    svm.airdrop(&attendee1.pubkey(), 2_000_000_000).unwrap();
    svm.airdrop(&attendee2.pubkey(), 2_000_000_000).unwrap();

    let ts = now - 10;
    let nonce: u64 = 55_667_788_990;
    let expected_expires_at = ts + attend_sol::MAX_QR_AGE_SECS + attend_sol::MAX_FUTURE_SKEW_SECS;
    let msg = format!("{event_id}:{ts}:{nonce}");

    let ed_ix = build_ed25519_inline_ix(&esp_key, msg.as_bytes());
    let rec_ix = build_record_ix(&program_id, &event_pda, &attendee1.pubkey(), ts, nonce);
    send_ixs(&mut svm, &[ed_ix, rec_ix], &attendee1).expect("check-in should succeed");

    let used_nonce_pda = derive_used_nonce_pda(&program_id, &event_pda, nonce);
    let nonce_rent = svm
        .get_account(&used_nonce_pda)
        .expect("UsedNonce PDA must exist")
        .lamports;
    assert!(nonce_rent > 0);

    // 1. Closing before expiry (at `now`) must fail with NonceNotExpired (Custom(6009))
    let close_early_ix = build_close_nonce_ix(&program_id, &event_pda, &organizer.pubkey(), nonce);
    let err_early = send_ixs(&mut svm, &[close_early_ix], &organizer)
        .expect_err("closing UsedNonce before expiry must fail");
    assert!(
        err_early.contains("Custom(6009)"),
        "expected NonceNotExpired (Custom(6009)), got: {err_early}"
    );

    // 2. Advancing Clock to exact `expires_at` must still fail (strict `now > expires_at`)
    let mut clock = svm.get_sysvar::<Clock>();
    clock.unix_timestamp = expected_expires_at;
    svm.set_sysvar(&clock);
    svm.expire_blockhash();

    let close_boundary_ix =
        build_close_nonce_ix(&program_id, &event_pda, &organizer.pubkey(), nonce);
    let err_boundary = send_ixs(&mut svm, &[close_boundary_ix], &organizer)
        .expect_err("closing UsedNonce at exact expires_at must fail");
    assert!(
        err_boundary.contains("Custom(6009)"),
        "expected NonceNotExpired (Custom(6009)) at boundary, got: {err_boundary}"
    );

    // 3. Advancing Clock past `expires_at` allows closing and reclaiming rent
    clock.unix_timestamp = expected_expires_at + 1;
    svm.set_sysvar(&clock);
    svm.expire_blockhash();

    let organizer_lamports_before = svm.get_account(&organizer.pubkey()).unwrap().lamports;
    let close_ok_ix = build_close_nonce_ix(&program_id, &event_pda, &organizer.pubkey(), nonce);
    send_ixs(&mut svm, &[close_ok_ix], &organizer)
        .expect("closing UsedNonce after expiry should succeed");

    let closed_account = svm.get_account(&used_nonce_pda);
    assert!(
        closed_account.is_none() || closed_account.as_ref().unwrap().lamports == 0,
        "UsedNonce PDA should be closed"
    );

    let organizer_lamports_after = svm.get_account(&organizer.pubkey()).unwrap().lamports;
    assert!(
        organizer_lamports_after > organizer_lamports_before,
        "recipient should receive reclaimed rent lamports (net of tx fee)"
    );

    // 4. Even after UsedNonce is closed, replaying the old QR must still fail with QrExpired
    let ed_replay = build_ed25519_inline_ix(&esp_key, msg.as_bytes());
    let rec_replay = build_record_ix(&program_id, &event_pda, &attendee2.pubkey(), ts, nonce);
    let err_replay = send_ixs(&mut svm, &[ed_replay, rec_replay], &attendee2)
        .expect_err("replaying QR after UsedNonce closure must still fail with QrExpired");
    assert!(
        err_replay.contains("Custom(6003)"),
        "expected QrExpired (Custom(6003)), got: {err_replay}"
    );
}

#[test]
fn test_compute_budget_prefix_compatible() {
    let now: i64 = 1_764_259_200;
    let event_id = "cb-prefix";
    let (mut svm, program_id, _organizer, esp_key, event_pda) =
        setup_initialized_event(now, event_id);

    let attendee = Keypair::new();
    svm.airdrop(&attendee.pubkey(), 2_000_000_000).unwrap();

    let nonce: u64 = 77_889_900_112;
    let msg = format!("{event_id}:{now}:{nonce}");
    let cb_ix = build_set_compute_unit_limit_ix(200_000);
    let ed_ix = build_ed25519_inline_ix(&esp_key, msg.as_bytes());
    let rec_ix = build_record_ix(&program_id, &event_pda, &attendee.pubkey(), now, nonce);

    send_ixs(&mut svm, &[cb_ix, ed_ix, rec_ix], &attendee)
        .expect("record_attendance preceded by ComputeBudget + Ed25519 should succeed");
}
