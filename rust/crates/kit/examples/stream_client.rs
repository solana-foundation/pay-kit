//! Pay for an x402 metered stream and write its bytes to stdout.
//!
//! ```bash
//! export STREAM_PAYER_KEY="$(cat ~/.config/solana/payer.json)"   # 64-byte keypair JSON, holds USDC
//! cargo run -p solana-pay-kit --example stream_client --features client -- \
//!     http://127.0.0.1:4570/song | ffplay -nodisp -autoexit -
//! ```
//!
//! The first chunk opens a `batch-settlement` channel escrowing
//! `STREAM_DEPOSIT` atomic units (default 20000 = 0.02 USDC); later chunks
//! are vouchers, with a top-up of the same size when the escrow runs out.
//! `STREAM_MAX_TOTAL` caps the whole stream (default 1000000 = 1 USDC).
//! `STREAM_RPC_URL` defaults to Surfpool at `http://127.0.0.1:8899`.

use std::sync::Arc;

use solana_pay_kit::solana_keychain::memory::MemorySigner;
use solana_pay_kit::x402::client::stream::{
    BatchStreamPayer, DataEncoding, StreamClient, StreamLimits,
};
use solana_pay_kit::x402::solana_rpc_client::rpc_client::RpcClient;

const DEFAULT_DEPOSIT: u64 = 20_000;
const DEFAULT_MAX_TOTAL: u64 = 1_000_000;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_logging();
    let url = std::env::args()
        .nth(1)
        .ok_or("usage: stream_client <metered stream URL>")?;
    let key = std::env::var("STREAM_PAYER_KEY")
        .map_err(|_| "set STREAM_PAYER_KEY to a 64-byte keypair JSON array")?;
    let signer = Arc::new(MemorySigner::from_private_key_string(&key)?);
    let rpc_url =
        std::env::var("STREAM_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:8899".into());
    let deposit = env_u64("STREAM_DEPOSIT", DEFAULT_DEPOSIT)?;
    let max_total = env_u64("STREAM_MAX_TOTAL", DEFAULT_MAX_TOTAL)?;

    let mut payer = BatchStreamPayer::new(signer, Arc::new(RpcClient::new(rpc_url)), deposit);
    let limits = StreamLimits {
        max_chunks: None,
        max_total: Some(max_total),
    };
    let client = StreamClient::new(limits, DataEncoding::Base64)?;
    let mut stdout = tokio::io::stdout();
    let summary = client.run(&url, &mut payer, &mut stdout).await?;
    eprintln!(
        "stream ended: {:?}; {} payments, {} receipts, {} bytes; refills {:?}",
        summary.end,
        summary.payments_sent,
        summary.receipts_applied,
        summary.bytes_written,
        summary.refill_outcomes
    );
    if let Some(channel) = payer.channel() {
        eprintln!(
            "channel {} charged {} of {} escrowed",
            channel.channel_id(),
            channel.charged_cumulative_amount(),
            channel.deposit()
        );
    }
    Ok(())
}

fn env_u64(name: &str, default: u64) -> Result<u64, Box<dyn std::error::Error>> {
    match std::env::var(name) {
        Ok(value) => Ok(value.parse().map_err(|e| format!("{name}: {e}"))?),
        Err(_) => Ok(default),
    }
}

/// Log the kit's `tracing` events to stderr; `RUST_LOG` overrides `info`.
fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}
