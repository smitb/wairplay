//! TLV8 encoding as used by HomeKit pairing. Values over 255 bytes are split
//! into consecutive fragments with the same type.

use std::collections::BTreeMap;

pub const METHOD: u8 = 0x00;
pub const IDENTIFIER: u8 = 0x01;
pub const SALT: u8 = 0x02;
pub const PUBLIC_KEY: u8 = 0x03;
pub const PROOF: u8 = 0x04;
pub const ENCRYPTED_DATA: u8 = 0x05;
pub const STATE: u8 = 0x06;
pub const ERROR: u8 = 0x07;
pub const SIGNATURE: u8 = 0x0a;
pub const FLAGS: u8 = 0x13;

pub fn encode(items: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(t, v) in items {
        if v.is_empty() {
            out.extend_from_slice(&[t, 0]);
            continue;
        }
        for chunk in v.chunks(255) {
            out.push(t);
            out.push(chunk.len() as u8);
            out.extend_from_slice(chunk);
        }
    }
    out
}

/// Decode into a map; fragments of the same type that follow each other are joined.
pub fn decode(mut data: &[u8]) -> BTreeMap<u8, Vec<u8>> {
    let mut map: BTreeMap<u8, Vec<u8>> = BTreeMap::new();
    let mut last: Option<u8> = None;
    while data.len() >= 2 {
        let (t, l) = (data[0], data[1] as usize);
        let v = &data[2..(2 + l).min(data.len())];
        if last == Some(t) {
            map.get_mut(&t).unwrap().extend_from_slice(v);
        } else {
            map.insert(t, v.to_vec());
        }
        last = Some(t);
        data = &data[(2 + l).min(data.len())..];
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_fragmented() {
        let big = vec![7u8; 600];
        let enc = encode(&[(STATE, &[1]), (PUBLIC_KEY, &big), (SALT, &[1, 2])]);
        assert_eq!(enc.len(), 3 + (2 + 255) * 2 + 2 + 90 + 4);
        let m = decode(&enc);
        assert_eq!(m[&STATE], vec![1]);
        assert_eq!(m[&PUBLIC_KEY], big);
        assert_eq!(m[&SALT], vec![1, 2]);
    }
}
