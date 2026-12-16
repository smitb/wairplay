//! The receiver's event channel: we connect to its eventPort and answer the
//! RTSP requests it sends us there (HAP-encrypted with the "Events" keys).

use std::net::SocketAddr;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::crypto::HapCipher;

pub async fn start(addr: SocketAddr, shared_secret: [u8; 32]) -> Result<()> {
    let mut stream = TcpStream::connect(addr).await.with_context(|| format!("connecting event channel {addr}"))?;
    // The receiver writes with what it calls the write key; we read with it.
    let mut cipher = HapCipher::with_labels(
        &shared_secret,
        b"Events-Salt",
        b"Events-Read-Encryption-Key",
        b"Events-Write-Encryption-Key",
    );
    tokio::spawn(async move {
        let mut plain: Vec<u8> = Vec::new();
        loop {
            let mut len = [0u8; 2];
            if stream.read_exact(&mut len).await.is_err() {
                tracing::debug!("event channel closed");
                break;
            }
            let mut body = vec![0u8; u16::from_le_bytes(len) as usize + 16];
            if stream.read_exact(&mut body).await.is_err() {
                break;
            }
            match cipher.decrypt_frame(len, &body) {
                Ok(p) => plain.extend(p),
                Err(e) => {
                    tracing::warn!("event channel: {e}");
                    break;
                }
            }
            // Answer every complete request with 200 OK.
            while let Some(end) = plain.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&plain[..end]).to_string();
                let clen: usize = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
                    .unwrap_or(0);
                if plain.len() < end + 4 + clen {
                    break;
                }
                let body = plain[end + 4..end + 4 + clen].to_vec();
                plain.drain(..end + 4 + clen);
                let cseq = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("cseq:").map(|v| v.trim().to_string()))
                    .unwrap_or_default();
                let first = head.lines().next().unwrap_or_default().to_string();
                match plist::from_bytes::<plist::Value>(&body) {
                    Ok(v) => tracing::debug!("event: {first}\n{}", crate::rtsp::plist_xml(&v)),
                    Err(_) => tracing::debug!("event: {first} ({} body bytes)", body.len()),
                }
                let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: 0\r\nAudio-Latency: 0\r\n\r\n");
                if stream.write_all(&cipher.encrypt(resp.as_bytes())).await.is_err() {
                    return;
                }
            }
        }
    });
    Ok(())
}
