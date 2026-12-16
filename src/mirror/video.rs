//! Screen-mirroring video stream: TCP to the receiver's dataPort, each packet a
//! 128-byte header followed by a payload. Codec data and heartbeats travel in
//! the clear; video payloads (AVCC NAL units) are protected per `Protection`.

use std::net::SocketAddr;

use aes::Aes128;
use anyhow::{Context, Result};
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha512};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::h264::{AccessUnit, avcc_record};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

pub const TYPE_VIDEO: u8 = 0;
pub const TYPE_CODEC: u8 = 1;
pub const TYPE_HEARTBEAT: u8 = 2;

/// Codec-data subtype; bit 0x02 asks the receiver to respect timestamps.
const SUBTYPE_CODEC: u16 = 0x0116;
const SUBTYPE_HEARTBEAT: u16 = 0x001e;
const FLAG_IDR: u8 = 0x10;

/// Derive the stream key and IV from the session AES key, as receivers do:
/// SHA-512("AirPlayStreamKey<id>" || key)[..16] and likewise for the IV.
/// (Legacy FairPlay path, used by UxPlay-style receivers.)
pub fn stream_key_iv(session_key: &[u8], stream_connection_id: u64) -> ([u8; 16], [u8; 16]) {
    let derive = |label: &str| {
        let mut h = Sha512::new();
        h.update(format!("{label}{stream_connection_id}").as_bytes());
        h.update(session_key);
        let d = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&d[..16]);
        out
    };
    (derive("AirPlayStreamKey"), derive("AirPlayStreamIV"))
}

/// HomeKit path: ChaCha20-Poly1305 key from the pair-verify secret.
pub fn datastream_key(shared_secret: &[u8], stream_connection_id: u64) -> [u8; 32] {
    crate::crypto::hkdf_sha512(
        shared_secret,
        format!("DataStream-Salt{stream_connection_id}").as_bytes(),
        b"DataStream-Output-Encryption-Key",
    )
}

pub fn header(size: usize, ptype: u8, flags: u8, subtype: u16, ts: u64) -> [u8; 128] {
    let mut h = [0u8; 128];
    h[0..4].copy_from_slice(&(size as u32).to_le_bytes());
    h[4] = ptype;
    h[5] = flags;
    h[6..8].copy_from_slice(&subtype.to_le_bytes());
    h[8..16].copy_from_slice(&ts.to_le_bytes());
    h
}

pub enum Protection {
    /// One AES-128-CTR keystream across all video payloads (FairPlay path).
    AesCtr(Box<Aes128Ctr>),
    /// Per-frame ChaCha20-Poly1305, header as AAD, nonce = frame counter (HomeKit path).
    ChaCha { key: [u8; 32], counter: u64 },
}

impl Protection {
    pub fn aes_ctr(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self::AesCtr(Box::new(Aes128Ctr::new(&key.into(), &iv.into())))
    }

    fn tag_len(&self) -> usize {
        if matches!(self, Self::ChaCha { .. }) { 16 } else { 0 }
    }
}

pub struct VideoStream {
    sock: tokio::net::tcp::OwnedWriteHalf,
    prot: Protection,
    sent_codec: Option<(Vec<u8>, Vec<u8>)>,
    width: u32,
    height: u32,
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl VideoStream {
    pub async fn connect(addr: SocketAddr, prot: Protection, width: u32, height: u32) -> Result<Self> {
        let sock = TcpStream::connect(addr).await.with_context(|| format!("connecting video stream {addr}"))?;
        sock.set_nodelay(true)?;
        let (mut rd, sock) = sock.into_split();
        let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = closed.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let t0 = std::time::Instant::now();
            let mut buf = [0u8; 4096];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) => { tracing::debug!("video: receiver closed the stream after {:?}", t0.elapsed()); break }
                    Ok(n) => tracing::debug!("video: receiver sent {n} bytes: {}", hex::encode(&buf[..n.min(64)])),
                    Err(e) => { tracing::debug!("video: read error after {:?}: {e}", t0.elapsed()); break }
                }
            }
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        Ok(Self { sock, prot, sent_codec: None, width, height, closed })
    }

    async fn send_codec(&mut self, sps: &[u8], pps: &[u8], ts: u64) -> Result<()> {
        let rec = avcc_record(sps, pps);
        let mut h = header(rec.len(), TYPE_CODEC, 0, SUBTYPE_CODEC, ts);
        let (w, hgt) = (self.width as f32, self.height as f32);
        for off in [16, 40, 56] {
            h[off..off + 4].copy_from_slice(&w.to_le_bytes());
            h[off + 4..off + 8].copy_from_slice(&hgt.to_le_bytes());
        }
        tracing::debug!("video: codec data {} bytes ({}x{})", rec.len(), self.width, self.height);
        let mut pkt = h.to_vec();
        pkt.extend_from_slice(&rec);
        self.sock.write_all(&pkt).await?;
        self.sent_codec = Some((sps.to_vec(), pps.to_vec()));
        Ok(())
    }

    /// Update the picture size announced in codec packets; a change re-sends codec data.
    pub fn set_size(&mut self, width: u32, height: u32) {
        if (width, height) != (self.width, self.height) {
            self.width = width;
            self.height = height;
            self.sent_codec = None;
        }
    }

    /// Send one access unit; (re)sends codec data first when SPS/PPS change.
    /// `ts` is a media timestamp from `timing::media_ts`.
    pub async fn send(&mut self, au: &AccessUnit, ts: u64) -> Result<()> {
        if let (Some(sps), Some(pps)) = (&au.sps, &au.pps) {
            let changed = self.sent_codec.as_ref().is_none_or(|(s, p)| s != sps || p != pps);
            if changed {
                self.send_codec(sps, pps, ts).await?;
            }
        }
        if self.sent_codec.is_none() {
            return Ok(()); // nothing is decodable before the first parameter sets
        }
        let mut payload = au.to_avcc();
        let flags = if au.keyframe { FLAG_IDR } else { 0 };
        let h = header(payload.len() + self.prot.tag_len(), TYPE_VIDEO, flags, 0, ts);
        match &mut self.prot {
            Protection::AesCtr(c) => c.apply_keystream(&mut payload),
            Protection::ChaCha { key, counter } => {
                payload = crate::crypto::seal(key, &crate::crypto::counter_nonce(*counter), &h, &payload);
                *counter += 1;
            }
        }
        tracing::trace!("video: frame {} bytes key={}", payload.len(), au.keyframe);
        let mut pkt = h.to_vec();
        pkt.extend_from_slice(&payload);
        self.sock.write_all(&pkt).await?;
        Ok(())
    }

    /// Whether the receiver has closed the stream.
    pub fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub async fn heartbeat(&mut self) -> Result<()> {
        self.sock.write_all(&header(0, TYPE_HEARTBEAT, 0, SUBTYPE_HEARTBEAT, 0)).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctr_runs_across_packets() {
        let (k, iv) = stream_key_iv(&[1u8; 16], 42);
        let mut one = Aes128Ctr::new(&k.into(), &iv.into());
        let mut whole = vec![0u8; 50];
        one.apply_keystream(&mut whole);

        let mut two = Aes128Ctr::new(&k.into(), &iv.into());
        let (mut a, mut b) = (vec![0u8; 17], vec![0u8; 33]);
        two.apply_keystream(&mut a);
        two.apply_keystream(&mut b);
        a.extend(b);
        assert_eq!(a, whole);
    }

    #[test]
    fn header_layout() {
        let h = header(0x0102, TYPE_CODEC, 0x10, SUBTYPE_CODEC, 0x1122334455667788);
        assert_eq!(&h[0..8], &[0x02, 0x01, 0, 0, 1, 0x10, 0x16, 0x01]);
        assert_eq!(&h[8..16], &0x1122334455667788u64.to_le_bytes());
    }
}
