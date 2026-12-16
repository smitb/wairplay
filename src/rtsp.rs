//! Minimal RTSP/HTTP client for the AirPlay control connection. After pair-verify
//! the connection switches to the HAP framed cipher in both directions.

use std::net::SocketAddr;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::crypto::HapCipher;

pub const USER_AGENT: &str = "AirPlay/550.10";

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn plist(&self) -> Result<plist::Value> {
        plist::from_bytes(&self.body).context("response body is not a plist")
    }

    pub fn ok(self) -> Result<Self> {
        if self.status != 200 {
            bail!("receiver answered {} {}", self.status, self.reason);
        }
        Ok(self)
    }
}

pub struct Conn {
    stream: TcpStream,
    cipher: Option<HapCipher>,
    /// Plaintext bytes received but not yet consumed.
    rbuf: Vec<u8>,
    cseq: u32,
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub extra_headers: Vec<(String, String)>,
}

impl Conn {
    pub async fn connect(addr: SocketAddr) -> Result<Self> {
        let stream = TcpStream::connect(addr).await.with_context(|| format!("connecting to {addr}"))?;
        stream.set_nodelay(true)?;
        Ok(Self {
            local: stream.local_addr()?,
            peer: addr,
            stream,
            cipher: None,
            rbuf: Vec::new(),
            cseq: 0,
            extra_headers: Vec::new(),
        })
    }

    pub fn enable_encryption(&mut self, cipher: HapCipher) {
        self.cipher = Some(cipher);
    }

    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    pub async fn request(
        &mut self,
        method: &str,
        uri: &str,
        content_type: Option<&str>,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Result<Response> {
        self.cseq += 1;
        let mut req = format!("{method} {uri} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: {USER_AGENT}\r\n", self.cseq);
        for (k, v) in &self.extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(ct) = content_type {
            req.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        let mut raw = req.into_bytes();
        raw.extend_from_slice(body);
        tracing::trace!("> {method} {uri} ({} body bytes)", body.len());

        let wire = match &mut self.cipher {
            Some(c) => c.encrypt(&raw),
            None => raw,
        };
        self.stream.write_all(&wire).await?;
        let resp = self.read_response().await?;
        tracing::debug!("{method} {uri} -> {} {}", resp.status, resp.reason);
        Ok(resp)
    }

    pub async fn post_plist(&mut self, uri: &str, v: &plist::Value) -> Result<Response> {
        let body = to_bplist(v)?;
        self.request("POST", uri, Some("application/x-apple-binary-plist"), &body, &[]).await
    }

    async fn fill(&mut self) -> Result<()> {
        match &mut self.cipher {
            None => {
                let mut tmp = [0u8; 8192];
                let n = self.stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("receiver closed the connection");
                }
                self.rbuf.extend_from_slice(&tmp[..n]);
            }
            Some(c) => {
                let mut len = [0u8; 2];
                self.stream.read_exact(&mut len).await.context("receiver closed the connection")?;
                let mut body = vec![0u8; u16::from_le_bytes(len) as usize + 16];
                self.stream.read_exact(&mut body).await?;
                let p = c.decrypt_frame(len, &body)?;
                self.rbuf.extend_from_slice(&p);
            }
        }
        Ok(())
    }

    async fn read_response(&mut self) -> Result<Response> {
        let head_end = loop {
            if let Some(i) = find(&self.rbuf, b"\r\n\r\n") {
                break i;
            }
            self.fill().await?;
        };
        let head = String::from_utf8_lossy(&self.rbuf[..head_end]).to_string();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap_or_default();
        let mut sp = status_line.splitn(3, ' ');
        let _proto = sp.next();
        let status: u16 = sp.next().unwrap_or("0").parse().context("bad status line")?;
        let reason = sp.next().unwrap_or("").to_string();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        let clen: usize = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(0);
        let total = head_end + 4 + clen;
        while self.rbuf.len() < total {
            self.fill().await?;
        }
        let body = self.rbuf[head_end + 4..total].to_vec();
        self.rbuf.drain(..total);
        Ok(Response { status, reason, headers, body })
    }
}

pub fn to_bplist(v: &plist::Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    plist::to_writer_binary(&mut out, v)?;
    Ok(out)
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// Render a plist as XML text (for logs and debugging).
pub fn plist_xml(v: &plist::Value) -> String {
    let mut out = Vec::new();
    let _ = plist::to_writer_xml(&mut out, v);
    String::from_utf8_lossy(&out).to_string()
}
