//! Small wrappers around the crypto primitives used by pairing and streaming.

use anyhow::{Result, anyhow};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha512;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS RNG unavailable");
    b
}

pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut okm = [0u8; 32];
    Hkdf::<Sha512>::new(Some(salt), ikm)
        .expand(info, &mut okm)
        .expect("32 bytes is a valid HKDF length");
    okm
}

/// 12-byte nonce: 4 zero bytes followed by an 8-byte label such as "PS-Msg05".
pub fn label_nonce(label: &[u8]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[12 - label.len()..].copy_from_slice(label);
    n
}

/// 12-byte nonce: 4 zero bytes followed by a little-endian 64-bit counter.
pub fn counter_nonce(c: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&c.to_le_bytes());
    n
}

pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(key.into());
    c.encrypt(nonce.into(), Payload { msg, aad }).expect("chacha20poly1305 encrypt")
}

pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let c = ChaCha20Poly1305::new(key.into());
    c.decrypt(nonce.into(), Payload { msg: ct, aad })
        .map_err(|_| anyhow!("authentication failed while decrypting"))
}

/// HAP framed transport cipher: each frame is a 2-byte LE length (also the AAD),
/// then up to 1024 bytes of ciphertext and a 16-byte tag.
pub struct HapCipher {
    write_key: [u8; 32],
    read_key: [u8; 32],
    write_ctr: u64,
    read_ctr: u64,
}

pub const HAP_FRAME: usize = 1024;

impl HapCipher {
    pub fn new(shared_secret: &[u8]) -> Self {
        Self::with_labels(shared_secret, b"Control-Salt", b"Control-Write-Encryption-Key", b"Control-Read-Encryption-Key")
    }

    pub fn with_labels(shared_secret: &[u8], salt: &[u8], write_info: &[u8], read_info: &[u8]) -> Self {
        Self {
            write_key: hkdf_sha512(shared_secret, salt, write_info),
            read_key: hkdf_sha512(shared_secret, salt, read_info),
            write_ctr: 0,
            read_ctr: 0,
        }
    }

    pub fn encrypt(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plain.len() + plain.len() / HAP_FRAME * 18 + 18);
        for chunk in plain.chunks(HAP_FRAME) {
            let len = (chunk.len() as u16).to_le_bytes();
            out.extend_from_slice(&len);
            out.extend(seal(&self.write_key, &counter_nonce(self.write_ctr), &len, chunk));
            self.write_ctr += 1;
        }
        out
    }

    /// Decrypt one frame; `len_bytes` is its 2-byte header and `body` ciphertext+tag.
    pub fn decrypt_frame(&mut self, len_bytes: [u8; 2], body: &[u8]) -> Result<Vec<u8>> {
        let p = open(&self.read_key, &counter_nonce(self.read_ctr), &len_bytes, body)?;
        self.read_ctr += 1;
        Ok(p)
    }

    #[cfg(test)]
    fn swapped(&self) -> Self {
        Self { write_key: self.read_key, read_key: self.write_key, write_ctr: 0, read_ctr: 0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hap_roundtrip() {
        let mut a = HapCipher::new(&[9u8; 32]);
        let mut b = a.swapped();
        let msg = vec![0x55u8; 2500];
        let ct = a.encrypt(&msg);
        let mut rest = &ct[..];
        let mut got = Vec::new();
        while !rest.is_empty() {
            let len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
            got.extend(b.decrypt_frame([rest[0], rest[1]], &rest[2..2 + len + 16]).unwrap());
            rest = &rest[2 + len + 16..];
        }
        assert_eq!(got, msg);
    }
}
