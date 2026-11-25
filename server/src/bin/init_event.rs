use attend_sol_server::solana::{
    build_signed_initialize_event_tx, decode_pubkey, encode_pubkey, SolanaRpcClient,
};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use std::env;
use std::fs;

/// Pure-Rust CLI helper to register an `EventAccount` PDA on Solana Devnet/Localnet.
///
/// Usage:
///   cargo run --bin init-event -- <PATH_TO_ORGANIZER_KEYPAIR_JSON>
///
/// Reads `SOLANA_RPC_URL`, `PROGRAM_ID`, `EVENT_ID`, `DEVICE_PUBKEY`, `SOLANA_CLUSTER`
/// from `server/.env` or environment variables.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();

    let keypair_path = env::args()
        .nth(1)
        .or_else(|| env::var("ORGANIZER_KEYPAIR").ok())
        .ok_or("Usage: cargo run --bin init-event -- <path/to/organizer-keypair.json>")?;

    let rpc_url =
        env::var("SOLANA_RPC_URL").unwrap_or_else(|_| "https://api.devnet.solana.com".to_string());
    let program_id_str = env::var("PROGRAM_ID").map_err(|_| "PROGRAM_ID env var is required")?;
    let device_pubkey_str =
        env::var("DEVICE_PUBKEY").map_err(|_| "DEVICE_PUBKEY env var is required")?;
    let event_id = env::var("EVENT_ID").unwrap_or_else(|_| "d3p26".to_string());
    let cluster = env::var("SOLANA_CLUSTER").unwrap_or_else(|_| "devnet".to_string());

    let raw_json = fs::read_to_string(&keypair_path)?;
    let keypair_bytes: Vec<u8> = serde_json::from_str(&raw_json)?;
    if keypair_bytes.len() < 32 {
        return Err("Solana keypair JSON must contain at least 32 bytes".into());
    }
    let mut secret_32 = [0u8; 32];
    secret_32.copy_from_slice(&keypair_bytes[..32]);

    let program_id = decode_pubkey(&program_id_str)?;
    let device_pubkey = decode_pubkey(&device_pubkey_str)?;

    let rpc = SolanaRpcClient::new(rpc_url.clone());
    let blockhash = rpc.get_latest_blockhash().await?;

    let prepared = build_signed_initialize_event_tx(
        &program_id,
        &secret_32,
        &event_id,
        &device_pubkey,
        &blockhash,
    )?;

    println!("RPC URL          : {rpc_url}");
    println!("Program ID       : {}", encode_pubkey(&program_id));
    println!("Organizer Pubkey : {}", encode_pubkey(&prepared.organizer_pubkey));
    println!("Device Pubkey    : {}", encode_pubkey(&device_pubkey));
    println!("Event ID         : {event_id}");
    println!("Event PDA        : {}", encode_pubkey(&prepared.event_pda));

    let tx_sig = rpc
        .send_signed_transaction(&B64_STD.encode(&prepared.tx_bytes))
        .await?;
    println!("Submitted Tx     : {tx_sig}");
    rpc.confirm_transaction(&tx_sig).await?;

    println!(
        "Confirmed! Explorer: https://explorer.solana.com/tx/{tx_sig}?cluster={cluster}"
    );
    Ok(())
}
