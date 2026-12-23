//! Sell a song by the second over x402 metered streaming (`batch-settlement`).
//!
//! The server reads a constant-bitrate MP3, offers it as a metered SSE
//! stream with `unit: "second"` and 2-second chunks (`refillAt` 1 s), and
//! paces delivery at 1.25x real time so the player's buffer stays ahead of
//! playback. Each chunk is one client-signed voucher; a background task
//! claims and settles vouchers on chain in batches.
//!
//! No audio ships with the repository. Generate a test tone, or point it at
//! any local CBR MP3:
//!
//! ```bash
//! ffmpeg -f lavfi -i "sine=frequency=440:duration=20" -ac 2 -ar 44100 -b:a 128k /tmp/tone.mp3
//! export MPP_OPERATOR_KEY="$(cat ~/.config/solana/operator.json)"   # 64-byte keypair JSON
//! export MPP_SECRET_KEY="$(openssl rand -hex 32)"                   # PayKit's challenge secret
//! cargo run -p solana-pay-kit --example axum_stream_song --features axum -- /tmp/tone.mp3
//! ```
//!
//! Environment: `MPP_OPERATOR_KEY` (required; sponsors channel rent and
//! signs redemptions), `MPP_SECRET_KEY` (required by `PayKit`), `STREAM_PAY_TO` (receiver), `STREAM_NETWORK` (`localnet` for a
//! mainnet-forked Surfpool, `devnet` for a devnet fork), `STREAM_RPC_URL` (default
//! Surfpool at `http://127.0.0.1:8899`), `STREAM_PRICE` (per 2-second chunk,
//! default `0.001`), `STREAM_BIND` (default `127.0.0.1:4570`).

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use solana_pay_kit::solana_keychain::memory::MemorySigner;
use solana_pay_kit::x402::server::stream::{
    BatchChunkScheme, MeteredStream, SendStatus, StreamConfig,
};
use solana_pay_kit::{paid_batch_stream, PayKit, PayKitConfig, StreamRequest};

/// Seconds of audio one chunk buys.
const SECONDS_PER_CHUNK: u64 = 2;

/// Seconds into a chunk at which the next one is offered.
const REFILL_AT_SECONDS: u64 = 1;

/// Delivery speed relative to playback: fast enough to keep a player's
/// buffer ahead of a refill round trip, slow enough to stay metered.
const PACE_NUMERATOR: u32 = 5;
const PACE_DENOMINATOR: u32 = 4;

/// Largest song the example loads into memory.
const SONG_BYTES_MAX: usize = 64 * 1024 * 1024;

/// How often vouchers are claimed and settled on chain.
const CLAIM_INTERVAL: Duration = Duration::from_secs(30);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    init_logging();
    let path = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("STREAM_SONG_PATH").ok())
        .ok_or("usage: axum_stream_song <path to a CBR mp3>")?;
    let song = std::fs::read(&path)?;
    if song.len() > SONG_BYTES_MAX {
        return Err(format!("{path} is larger than {SONG_BYTES_MAX} bytes").into());
    }
    let bitrate_kbps = mp3_bitrate_kbps(&song).ok_or("not a constant-bitrate MP3; convert it first: ffmpeg -i in.m4a -vn -ac 2 -b:a 128k out.mp3")?;
    let bytes_per_second = bitrate_kbps as usize * 1000 / 8;
    let seconds = song.len().div_ceil(bytes_per_second);
    eprintln!("{path}: {bitrate_kbps} kbps, about {seconds} s");

    let pay = paykit()?;
    spawn_claimer(&pay);
    let config = StreamConfig::new(
        Some("second".into()),
        SECONDS_PER_CHUNK,
        // The whole song, so a client can price it before it pays.
        Some((seconds as u64).div_ceil(SECONDS_PER_CHUNK)),
        Some(REFILL_AT_SECONDS),
    )?;
    let price = std::env::var("STREAM_PRICE").unwrap_or_else(|_| "0.001".into());
    let song = Arc::new(song);
    let producer = move |_request: StreamRequest, stream: MeteredStream<BatchChunkScheme>| {
        play(song.clone(), bytes_per_second, stream)
    };
    let app = Router::new().route("/song", paid_batch_stream(producer, &price, config, &pay)?);
    let bind = std::env::var("STREAM_BIND").unwrap_or_else(|_| "127.0.0.1:4570".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    eprintln!("listening on http://{bind}/song ({price} per {SECONDS_PER_CHUNK} s)");
    axum::serve(listener, app).await?;
    Ok(())
}

/// Send the song one second per send, paced at 1.25x real time.
async fn play(
    song: Arc<Vec<u8>>,
    bytes_per_second: usize,
    mut stream: MeteredStream<BatchChunkScheme>,
) {
    let period = Duration::from_secs(1) * PACE_DENOMINATOR / PACE_NUMERATOR;
    let mut pace = tokio::time::interval(period);
    for second in song.chunks(bytes_per_second) {
        pace.tick().await;
        match stream.send_bytes(second, 1).await {
            Ok(SendStatus::Delivered) => {}
            Ok(SendStatus::Ended(end)) => {
                eprintln!("stream {} ended early: {end:?}", stream.id());
                return;
            }
            Err(error) => {
                eprintln!("stream {} failed: {error}", stream.id());
                return;
            }
        }
    }
    let id = stream.id().clone();
    let end = stream.end().await;
    eprintln!("stream {id} ended: {end:?}");
}

fn paykit() -> Result<PayKit, Box<dyn std::error::Error>> {
    let operator_json = std::env::var("MPP_OPERATOR_KEY")
        .map_err(|_| "set MPP_OPERATOR_KEY to a 64-byte keypair JSON array")?;
    let operator = MemorySigner::from_private_key_string(&operator_json)?;
    let pay_to = std::env::var("STREAM_PAY_TO")
        .unwrap_or_else(|_| "CXhrFZJLKqjzmP3sjYLcF4dTeXWKCy9e2SXXZ2Yo6MPY".into());
    let rpc_url =
        std::env::var("STREAM_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:8899".into());
    // `localnet` assumes a Surfpool forked from mainnet; a fork of devnet
    // needs `devnet`, whose payment-channels deployment has its own treasury.
    let network = std::env::var("STREAM_NETWORK").unwrap_or_else(|_| "localnet".into());
    Ok(PayKit::new(PayKitConfig {
        realm: Some("axum-stream-song".into()),
        store: Some(Arc::new(solana_pay_kit::mpp::store::MemoryStore::new())),
        recipient: pay_to,
        network,
        rpc_url: Some(rpc_url),
        fee_payer_signer: Some(Arc::new(operator)),
        ..Default::default()
    })?)
}

/// Redeem vouchers out of band: `claim` advances each channel's on-chain
/// watermark, `settle` pays the claimed delta to `payTo`.
fn spawn_claimer(pay: &PayKit) {
    let Some(batch) = pay.x402_batch().cloned() else {
        return;
    };
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CLAIM_INTERVAL);
        tick.tick().await;
        loop {
            tick.tick().await;
            let channels: Vec<String> = match batch.store().list_channels().await {
                Ok(states) => states.into_iter().map(|state| state.channel_id).collect(),
                Err(error) => {
                    eprintln!("claimer: channel listing failed: {error}");
                    continue;
                }
            };
            if channels.is_empty() {
                continue;
            }
            match batch.claim(&channels).await {
                Ok(signatures) => eprintln!("claimer: claimed {signatures:?}"),
                Err(error) => {
                    eprintln!("claimer: claim failed: {error}");
                    continue;
                }
            }
            match batch.settle(&channels).await {
                Ok(signatures) => eprintln!("claimer: settled {signatures:?}"),
                Err(error) => eprintln!("claimer: settle failed: {error}"),
            }
        }
    });
}

/// Bitrate of the MPEG audio Layer III frame that must start right after any
/// ID3v2 tag. The header is not searched for: other containers (an `.m4a`,
/// say) contain byte pairs that look like a frame sync, and pacing a file by
/// a bitrate read from one of them streams garbage at the wrong rate.
fn mp3_bitrate_kbps(bytes: &[u8]) -> Option<u32> {
    const MPEG1_LAYER3_KBPS: [u32; 15] = [
        0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const MPEG2_LAYER3_KBPS: [u32; 15] =
        [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let start = id3v2_length(bytes);
    let header = bytes.get(start..start.checked_add(4)?)?;
    let is_sync = header[0] == 0xFF && header[1] & 0xE0 == 0xE0;
    let version = (header[1] >> 3) & 0b11; // 3 = MPEG-1, 2 = MPEG-2, 0 = MPEG-2.5
    let layer = (header[1] >> 1) & 0b11; // 1 = Layer III
    let index = usize::from(header[2] >> 4);
    if !is_sync || layer != 1 || version == 1 || index == 0 || index == 15 {
        return None;
    }
    Some(if version == 3 {
        MPEG1_LAYER3_KBPS[index]
    } else {
        MPEG2_LAYER3_KBPS[index]
    })
}

/// Length of a leading ID3v2 tag (its size field is four 7-bit bytes).
fn id3v2_length(bytes: &[u8]) -> usize {
    match bytes.get(..10) {
        Some([b'I', b'D', b'3', _, _, flags, a, b, c, d]) => {
            let size = (usize::from(*a) << 21)
                | (usize::from(*b) << 14)
                | (usize::from(*c) << 7)
                | usize::from(*d);
            let footer = if flags & 0x10 != 0 { 10 } else { 0 };
            10 + size + footer
        }
        _ => 0,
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
