//! Screen-mirroring audio: RTP over UDP (payload type 96), 352 frames of
//! 16-bit big-endian stereo PCM per packet. In HomeKit mode each payload is
//! sealed with ChaCha20-Poly1305 under the stream's `shk`, the RTP timestamp
//! and SSRC (header bytes 4..12) as AAD, and the 8-byte nonce counter appended.
//! Sync packets on the control port tie RTP time to our NTP clock.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::net::UdpSocket;

use crate::capture::audio::{CHANNELS, Chunk, RATE};
use crate::crypto::{counter_nonce, seal};

pub const FRAMES_PER_PACKET: usize = 352;

pub struct AudioStream {
    data: UdpSocket,
    control: UdpSocket,
    control_peer: SocketAddr,
    key: [u8; 32],
    counter: u64,
    seq: u16,
    /// RTP timestamp of the next packet.
    rtp: u32,
    ssrc: u32,
    /// Samples (interleaved) waiting to fill a packet.
    pending: Vec<i16>,
    /// Instant at which the last pending sample was captured.
    pending_at: Option<Instant>,
    first: bool,
    /// Playback delay announced in sync packets, in frames.
    latency: u32,
    last_sync: Option<Instant>,
}

impl AudioStream {
    pub async fn connect(data_peer: SocketAddr, control: UdpSocket, control_peer: SocketAddr, key: [u8; 32], ssrc: u32, latency_ms: u32) -> Result<Self> {
        let data = UdpSocket::bind(if data_peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
        data.connect(data_peer).await?;
        Ok(Self {
            data,
            control,
            control_peer,
            key,
            counter: 0,
            seq: u16::from_le_bytes(crate::crypto::random::<2>()),
            rtp: u32::from_le_bytes(crate::crypto::random::<4>()),
            ssrc,
            pending: Vec::new(),
            pending_at: None,
            first: true,
            latency: RATE * latency_ms / 1000,
            last_sync: None,
        })
    }

    pub async fn push(&mut self, chunk: Chunk) -> Result<()> {
        self.pending.extend_from_slice(&chunk.samples);
        self.pending_at = Some(chunk.at);
        let per_packet = FRAMES_PER_PACKET * CHANNELS as usize;
        while self.pending.len() >= per_packet {
            // Capture time of this packet's first sample, from the end of the buffer.
            let frames_after = (self.pending.len() / CHANNELS as usize) as u64;
            let at = self.pending_at.unwrap() - Duration::from_nanos(frames_after * 1_000_000_000 / RATE as u64);
            let pkt: Vec<i16> = self.pending.drain(..per_packet).collect();
            if self.last_sync.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
                self.send_sync(at).await?;
            }
            self.send_packet(&pkt).await?;
        }
        Ok(())
    }

    async fn send_sync(&mut self, at: Instant) -> Result<()> {
        let mut p = [0u8; 20];
        p[0] = if self.last_sync.is_none() { 0x90 } else { 0x80 };
        p[1] = 0xd4;
        p[2..4].copy_from_slice(&7u16.to_be_bytes());
        p[4..8].copy_from_slice(&self.rtp.wrapping_sub(self.latency).to_be_bytes());
        p[8..16].copy_from_slice(&crate::timing::ntp_at(at).to_be_bytes());
        p[16..20].copy_from_slice(&self.rtp.to_be_bytes());
        self.control.send_to(&p, self.control_peer).await?;
        self.last_sync = Some(Instant::now());
        Ok(())
    }

    async fn send_packet(&mut self, samples: &[i16]) -> Result<()> {
        let mut hdr = [0u8; 12];
        hdr[0] = 0x80;
        hdr[1] = if self.first { 0xe0 } else { 0x60 };
        hdr[2..4].copy_from_slice(&self.seq.to_be_bytes());
        hdr[4..8].copy_from_slice(&self.rtp.to_be_bytes());
        hdr[8..12].copy_from_slice(&self.ssrc.to_be_bytes());
        let pcm: Vec<u8> = samples.iter().flat_map(|s| s.to_be_bytes()).collect();
        let nonce = counter_nonce(self.counter);
        let mut pkt = hdr.to_vec();
        pkt.extend(seal(&self.key, &nonce, &hdr[4..12], &pcm));
        pkt.extend_from_slice(&nonce[4..]);
        self.data.send(&pkt).await?;
        self.counter += 1;
        self.first = false;
        self.seq = self.seq.wrapping_add(1);
        self.rtp = self.rtp.wrapping_add(FRAMES_PER_PACKET as u32);
        Ok(())
    }
}
