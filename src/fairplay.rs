//! FairPlay "selector 2" (FPLY version 2) — the sender side.
//!
//! Ported from the clean-room receiver in UxPlay (lib/fairplay_v2/fairplay_v2.c,
//! Copyright (C) 2026 Omar Roth, LGPL-2.1-or-later). The receiver encrypts its
//! 128-byte SAP with a white-box-free AES variant and decrypts ours with the
//! inverse, so a sender runs the same transform the other way round:
//!
//! 1. -> FPLY 2/1 type 1: [2, 0, mode, 0xbb]
//! 2. <- type 2: [2, mode] + encrypt_sap(receiver_sap)
//! 3. -> type 3: [mode, 8f 1a 9c] + encrypt_sap(sender_sap) + HMAC-SHA1(mac_key, [2,2])
//! 4. <- type 4: the same HMAC
//!
//! The media key is then wrapped into a 72-byte `ekey` with keys derived from
//! both SAPs (MD5 for the wrapping key, SHA-1 for the MAC key).

use aes::Aes128;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use anyhow::{Result, bail, ensure};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::{Digest, Sha1};

use crate::rtsp::Conn;

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INPUT_MASKS: [[u8; 16]; 4] = [
    [0; 16],
    [0; 16],
    [0x08, 0x0e, 0x31, 0x5d, 0xcc, 0xc1, 0x4e, 0x78, 0x90, 0x27, 0x54, 0xd8, 0x16, 0xda, 0x41, 0x38],
    [0; 16],
];

const OUTPUT_MASKS: [[u8; 16]; 4] = [
    [0xd7, 0x22, 0xa1, 0xba, 0xaa, 0x10, 0x8a, 0xf5, 0xc0, 0xd8, 0x0b, 0x3c, 0xff, 0xed, 0x93, 0xe1],
    [0x4b, 0x66, 0x8f, 0x57, 0xa9, 0x03, 0x86, 0x9d, 0xff, 0xdc, 0x78, 0x12, 0xb5, 0x70, 0x3e, 0xc5],
    [0xbc, 0xb7, 0x4b, 0xb1, 0xce, 0xdd, 0xd3, 0x5e, 0x09, 0xc8, 0x2a, 0x73, 0xe6, 0x63, 0x76, 0xee],
    [0x03, 0xe9, 0x4b, 0xd9, 0x12, 0xaf, 0x45, 0x8d, 0xc7, 0x7a, 0xf2, 0x51, 0x72, 0x6c, 0x16, 0xa5],
];

const CHAIN_MASKS: [[u8; 16]; 4] = [
    [0x30, 0xe1, 0xe4, 0x4f, 0xaa, 0x03, 0x6e, 0x66, 0xde, 0xd2, 0x38, 0xde, 0xc6, 0x05, 0x20, 0x3a],
    [0x75, 0x6e, 0xb0, 0x0f, 0xe6, 0xfa, 0x0e, 0xa3, 0xb6, 0xf0, 0x8b, 0x77, 0xfc, 0x72, 0x46, 0x27],
    [0x1b, 0x5a, 0x63, 0x54, 0xa4, 0xf2, 0x59, 0x31, 0x77, 0x8e, 0xd0, 0x05, 0xbc, 0x0f, 0x72, 0xe4],
    [0x6a, 0x63, 0x60, 0xe5, 0xe0, 0xc5, 0xed, 0xa4, 0x76, 0x0f, 0x48, 0xd5, 0x5e, 0x80, 0x92, 0x84],
];

const ROUND_KEYS_HEX: [&str; 4] = [
    concat!(
        "523263286e2de137049c00832cd65607", "0628a0846816a5207280964167be739d",
        "aaa7fe01c2b15b21b031cd60d78fbefd", "dd09aa0f1fb8f12eaf893c4e780682b3",
        "ba1ac7b3a5a2369d0a2b0ad3722d8860", "72de17f3d77c216edd572bbdaf7aa3dd",
        "88d4d68a5fa8f7e482ffdc592d857f84", "5f06895200ae7eb68251a2efafd4dd6b",
        "97c7f62b9769889d15382a72baecf719", "42af22dfd5c6aa42c0fe80307a127729",
        "6a7826bfc28ca7b268baa64b2d9d49bf",
    ),
    concat!(
        "d5a9ce40a0f13f2229f9fc95e08eec56", "8e837ccb618bcbd7015ec427a8d25093",
        "39d0a009585b6bde5905aff9f1d7ff6a", "33c6a2a86b9dc9763298668fc34f99e5",
        "bf287b86d4b5b2f0e62dd47f25624d9a", "05cbc3b9d17e71493753a5361231e8ac",
        "e2505270332e2339047d860f164c6ea3", "8bcf5837b8e17b0ebc9cfd01aad093a2",
        "7b13629bc3f219957f6ee494d5be7736", "cee667980d147e0d727a9a99a7c4edaf",
        "afd5919340a4e654640182428969293a",
    ),
    concat!(
        "86989d3be7920dc2f5e37fd5f61124af", "7494da7735e813a22e6ac2d994cda344",
        "cb9ec155fe76d2f7d01c102e44d1b36a", "f1f3c34e0f8511b9df9901979b48b2fd",
        "abc4975aa44186e37bd88774e0903589", "db5230bb7f13b65804cb312ce45b04a5",
        "c2a036d2bdb3808ab978b1a65d23b503", "a4754d9e19c6cd14a0be7cb2fd9dc9b1",
        "7aa885ca636e48dec3d0346c3e4dfddd", "82fc4478e1920ca6224238ca1c0fc517",
        "7eedff55ed156b1c0842aafbfbe63371",
    ),
    concat!(
        "48cb53065e61a30ea823779991ed11e3", "5c6b5d40f0605667e9369b7a54370eb8",
        "c4c0316034a06707dd96fc7d89a1f2c5", "f24997c7c6e9f0c01b7f0cbd92defe78",
        "e7f22b88211bdb483a64d7f5a8ba298d", "0357764a224cad0218287af7b092537a",
        "6cbaacad4ef601af56de7b58e64c2822", "058e3f234b783e8c1da645d4fbea6df6",
        "02b27d2c49ca43a0546c0674af866b82", "5dcd6e5514072df5406b2b81efed4003",
        "3d2d5e53386c7df2add2e1aff7294558",
    ),
];

const MAC_PREFIX: &[u8; 16] = b"asdiuAD8AKA9a>/?";
const MAC_SUFFIX: &[u8; 16] = b"!D4H&2*203kjgha9";
const WRAP_PREFIX: &[u8; 16] = b"#l*GY&cqnwo*&5sd";
const WRAP_SUFFIX: &[u8; 16] = b"57bv&%niulqpdg3z";

/// The FairPlay "mode" we request; any of 0..4 works with the transform above.
pub const MODE: u8 = 2;

fn round_keys(mode: u8) -> [[u8; 16]; 11] {
    let raw = hex::decode(ROUND_KEYS_HEX[mode as usize]).expect("valid round key table");
    let mut k = [[0u8; 16]; 11];
    for (i, chunk) in raw.chunks(16).enumerate() {
        k[i].copy_from_slice(chunk);
    }
    k
}

fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
    }
    p
}

fn shift_rows(s: &mut [u8; 16]) {
    let p = *s;
    for row in 0..4 {
        for col in 0..4 {
            s[4 * col + row] = p[4 * ((col + row) & 3) + row];
        }
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let p = *s;
    for row in 0..4 {
        for col in 0..4 {
            s[4 * col + row] = p[4 * ((col + 4 - row) & 3) + row];
        }
    }
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let o = c * 4;
        let (a, b, cc, d) = (s[o], s[o + 1], s[o + 2], s[o + 3]);
        s[o] = gmul(a, 2) ^ gmul(b, 3) ^ cc ^ d;
        s[o + 1] = a ^ gmul(b, 2) ^ gmul(cc, 3) ^ d;
        s[o + 2] = a ^ b ^ gmul(cc, 2) ^ gmul(d, 3);
        s[o + 3] = gmul(a, 3) ^ b ^ cc ^ gmul(d, 2);
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let o = c * 4;
        let (a, b, cc, d) = (s[o], s[o + 1], s[o + 2], s[o + 3]);
        s[o] = gmul(a, 14) ^ gmul(b, 11) ^ gmul(cc, 13) ^ gmul(d, 9);
        s[o + 1] = gmul(a, 9) ^ gmul(b, 14) ^ gmul(cc, 11) ^ gmul(d, 13);
        s[o + 2] = gmul(a, 13) ^ gmul(b, 9) ^ gmul(cc, 14) ^ gmul(d, 11);
        s[o + 3] = gmul(a, 11) ^ gmul(b, 13) ^ gmul(cc, 9) ^ gmul(d, 14);
    }
}

fn xor16(s: &mut [u8; 16], k: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= k[i];
    }
}

fn encrypt_block(s: &mut [u8; 16], k: &[[u8; 16]; 11]) {
    xor16(s, &k[0]);
    s.iter_mut().for_each(|b| *b = SBOX[*b as usize]);
    shift_rows(s);
    for r in 1..10 {
        mix_columns(s);
        xor16(s, &k[r]);
        s.iter_mut().for_each(|b| *b = SBOX[*b as usize]);
        shift_rows(s);
    }
    xor16(s, &k[10]);
}

fn decrypt_block(s: &mut [u8; 16], k: &[[u8; 16]; 11]) {
    let mut inv = [0u8; 256];
    for (i, &v) in SBOX.iter().enumerate() {
        inv[v as usize] = i as u8;
    }
    xor16(s, &k[10]);
    for r in (1..10).rev() {
        inv_shift_rows(s);
        s.iter_mut().for_each(|b| *b = inv[*b as usize]);
        xor16(s, &k[r]);
        inv_mix_columns(s);
    }
    inv_shift_rows(s);
    s.iter_mut().for_each(|b| *b = inv[*b as usize]);
    xor16(s, &k[0]);
}

pub fn encrypt_sap(mode: u8, plain: &[u8; 128]) -> [u8; 128] {
    let m = mode as usize;
    let keys = round_keys(mode);
    let mut out = [0u8; 128];
    let mut prev = [0u8; 16];
    for blk in 0..8 {
        let mut st = [0u8; 16];
        for i in 0..16 {
            st[i] = plain[blk * 16 + i] ^ INPUT_MASKS[m][i];
            if blk > 0 {
                st[i] ^= prev[i] ^ CHAIN_MASKS[m][i];
            }
        }
        encrypt_block(&mut st, &keys);
        prev = st;
        for i in 0..16 {
            out[blk * 16 + i] = st[i] ^ OUTPUT_MASKS[m][i];
        }
    }
    out
}

pub fn decrypt_sap(mode: u8, enc: &[u8; 128]) -> [u8; 128] {
    let m = mode as usize;
    let keys = round_keys(mode);
    let mut out = [0u8; 128];
    let mut prev = [0u8; 16];
    for blk in 0..8 {
        let mut st = [0u8; 16];
        for i in 0..16 {
            st[i] = enc[blk * 16 + i] ^ OUTPUT_MASKS[m][i];
        }
        let cur = st;
        decrypt_block(&mut st, &keys);
        for i in 0..16 {
            out[blk * 16 + i] = st[i] ^ INPUT_MASKS[m][i];
            if blk > 0 {
                out[blk * 16 + i] ^= prev[i] ^ CHAIN_MASKS[m][i];
            }
        }
        prev = cur;
    }
    out
}

fn record(rtype: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = b"FPLY".to_vec();
    v.extend_from_slice(&[2, 1, rtype, 0]);
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn check_record(r: &[u8], rtype: u8, len: usize) -> Result<()> {
    ensure!(r.len() == 12 + len, "fp-setup: reply is {} bytes, expected {}", r.len(), 12 + len);
    ensure!(&r[..4] == b"FPLY" && (r[4] == 2 || r[4] == 3) && r[5] == 1 && r[6] == rtype, "fp-setup: unexpected reply header {}", hex::encode(&r[..12]));
    Ok(())
}

/// Established FairPlay context: both SAPs.
pub struct FairPlay {
    sender_sap: [u8; 128],
    receiver_sap: [u8; 128],
}

impl FairPlay {
    fn mac_key(&self) -> [u8; 20] {
        let mut h = Sha1::new();
        h.update(MAC_PREFIX);
        h.update(self.sender_sap);
        h.update(self.receiver_sap);
        h.update(MAC_SUFFIX);
        h.finalize().into()
    }

    fn wrapping_key(&self) -> [u8; 16] {
        let mut h = Md5::new();
        h.update(WRAP_PREFIX);
        h.update(self.sender_sap);
        h.update(self.receiver_sap);
        h.update(WRAP_SUFFIX);
        h.finalize().into()
    }

    fn hmac(&self, data: &[u8]) -> [u8; 20] {
        let mut m = <Hmac<Sha1> as hmac::KeyInit>::new_from_slice(&self.mac_key()).expect("any HMAC key length");
        m.update(data);
        m.finalize().into_bytes().into()
    }

    /// The confirmation both sides exchange in messages 3 and 4.
    pub fn confirmation(&self) -> [u8; 20] {
        self.hmac(&[2, 2])
    }

    /// Wrap a 16-byte media key into the 72-byte `ekey` the receiver unwraps.
    pub fn wrap_key(&self, raw_key: &[u8; 16]) -> [u8; 72] {
        let mut e = [0u8; 72];
        e[..8].copy_from_slice(b"FPLY\x01\x02\x01\x00");
        e[8..12].copy_from_slice(&60u32.to_be_bytes());
        // 12..16 stay zero.
        let r = crate::crypto::random::<16>();
        for i in 0..16 {
            e[16 + i] = r[i] ^ raw_key[i];
        }
        e[32..36].copy_from_slice(&16u32.to_be_bytes());
        let mut auth = e[..36].to_vec();
        auth.extend_from_slice(raw_key);
        let mac = self.hmac(&auth);
        e[36..56].copy_from_slice(&mac);
        let cipher = Aes128::new(&self.wrapping_key().into());
        let mut blk = r.into();
        cipher.encrypt_block(&mut blk);
        e[56..72].copy_from_slice(&blk);
        e
    }

    /// Run the four-message handshake over `/fp-setup`.
    pub async fn handshake(conn: &mut Conn) -> Result<Self> {
        // No X-Apple-ET header: with it, tvOS falls back to FairPlay v3.
        let hdrs: &[(&str, &str)] = &[];
        let m1 = record(1, &[2, 0, MODE, 0xbb]);
        let r = conn.request("POST", "/fp-setup", Some("application/octet-stream"), &m1, hdrs).await?;
        if r.status != 200 {
            bail!("fp-setup 1: receiver answered {} {}", r.status, r.reason);
        }
        check_record(&r.body, 2, 130)?;
        ensure!(r.body[12] == 2 && r.body[13] == MODE, "fp-setup 1: unexpected selector/mode {:?}", &r.body[12..14]);
        let enc: [u8; 128] = r.body[14..142].try_into()?;
        let receiver_sap = decrypt_sap(MODE, &enc);
        tracing::debug!("fp-setup: receiver SAP starts {}", hex::encode(&receiver_sap[..8]));

        let mut sender_sap = [0u8; 128];
        sender_sap[1] = 1;
        sender_sap[2..].copy_from_slice(&crate::crypto::random::<126>());
        let fp = FairPlay { sender_sap, receiver_sap };

        let mut p = vec![MODE, 0x8f, 0x1a, 0x9c];
        p.extend_from_slice(&encrypt_sap(MODE, &sender_sap));
        p.extend_from_slice(&fp.confirmation());
        let r = conn.request("POST", "/fp-setup", Some("application/octet-stream"), &record(3, &p), hdrs).await?;
        if r.status != 200 {
            bail!("fp-setup 2: receiver answered {} {}", r.status, r.reason);
        }
        check_record(&r.body, 4, 20)?;
        ensure!(r.body[12..32] == fp.confirmation(), "fp-setup 2: receiver confirmation does not match");
        Ok(fp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockCipherDecrypt;

    #[test]
    fn sap_roundtrip_all_modes() {
        let mut p = [0u8; 128];
        for (i, b) in p.iter_mut().enumerate() {
            *b = (i * 7 + 3) as u8;
        }
        for mode in 0..4 {
            assert_eq!(decrypt_sap(mode, &encrypt_sap(mode, &p)), p);
        }
    }

    /// Unwrap as the receiver does (UxPlay fairplay_v2_decrypt_key) and compare.
    #[test]
    fn ekey_unwraps() {
        let fp = FairPlay { sender_sap: [3u8; 128], receiver_sap: [9u8; 128] };
        let key = [0x42u8; 16];
        let e = fp.wrap_key(&key);
        let cipher = Aes128::new(&fp.wrapping_key().into());
        let mut blk: aes::Block = <[u8; 16]>::try_from(&e[56..72]).unwrap().into();
        cipher.decrypt_block(&mut blk);
        let mut rec = [0u8; 16];
        for i in 0..16 {
            rec[i] = blk[i] ^ e[16 + i];
        }
        assert_eq!(rec, key);
        let mut auth = e[..36].to_vec();
        auth.extend_from_slice(&rec);
        assert_eq!(fp.hmac(&auth), e[36..56]);
    }
}
