//! NTP-style timing responder: the receiver sends 32-byte timing requests
//! (0x80 0xd2) to our timingPort and we answer (0x80 0xd3) with our clock.
//! The same monotonic clock stamps every video and audio packet.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::UdpSocket;

/// Seconds between the NTP epoch (1900) and our clock's zero. Like the
/// reference senders, our clock is monotonic and starts near zero; the NTP
/// replies add the 1900-epoch offset, the media headers do not.
const NTP_EPOCH_SECS: u64 = 2_208_988_800;

fn origin() -> Instant {
    static O: OnceLock<Instant> = OnceLock::new();
    *O.get_or_init(|| Instant::now() - Duration::from_secs(1))
}

fn fixed(d: Duration) -> u64 {
    ((d.as_secs() & 0xffff_ffff) << 32) | (((d.subsec_nanos() as u64) << 32) / 1_000_000_000)
}

/// Media timestamp (32.32 fixed point, monotonic, no epoch) for an instant.
pub fn media_ts(t: Instant) -> u64 {
    fixed(t.saturating_duration_since(origin()))
}

/// Media timestamp for now.
pub fn media_now() -> u64 {
    media_ts(Instant::now())
}

/// NTP timestamp of an instant on our clock (as served in timing replies).
pub fn ntp_at(t: Instant) -> u64 {
    media_ts(t).wrapping_add(NTP_EPOCH_SECS << 32)
}

/// Our clock as an NTP timestamp, used in timing replies.
pub fn ntp_now() -> u64 {
    media_now().wrapping_add(NTP_EPOCH_SECS << 32)
}

pub struct TimingServer {
    pub port: u16,
}

impl TimingServer {
    pub async fn start() -> Result<Self> {
        let sock = UdpSocket::bind("0.0.0.0:0").await?;
        let port = sock.local_addr()?.port();
        tokio::spawn(async move {
            let mut buf = [0u8; 128];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else { break };
                let recv = ntp_now();
                if n < 32 || buf[1] & 0x7f != 0x52 {
                    tracing::trace!("timing: ignoring {n}-byte packet type {:#x}", buf[1]);
                    continue;
                }
                let mut reply = [0u8; 32];
                reply[0] = 0x80;
                reply[1] = 0xd3;
                reply[2..4].copy_from_slice(&buf[2..4]);
                reply[8..16].copy_from_slice(&buf[24..32]); // origin = their transmit time
                reply[16..24].copy_from_slice(&recv.to_be_bytes());
                reply[24..32].copy_from_slice(&ntp_now().to_be_bytes());
                tracing::trace!("timing: reply to {from}");
                let _ = sock.send_to(&reply, from).await;
            }
        });
        Ok(Self { port })
    }
}
