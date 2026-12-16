//! SRP-6a client with the RFC 5054 3072-bit group, g = 5 and SHA-512, as HomeKit uses.

use num_bigint::BigUint;
use sha2::{Digest, Sha512};

const N_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);
const N_LEN: usize = 384;

fn n() -> BigUint {
    BigUint::parse_bytes(N_HEX.as_bytes(), 16).unwrap()
}

fn g() -> BigUint {
    BigUint::from(5u32)
}

fn pad(x: &BigUint) -> Vec<u8> {
    let b = x.to_bytes_be();
    let mut v = vec![0u8; N_LEN.saturating_sub(b.len())];
    v.extend_from_slice(&b);
    v
}

fn h(parts: &[&[u8]]) -> Vec<u8> {
    let mut d = Sha512::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().to_vec()
}

pub struct SrpClient {
    a: BigUint,
    pub a_pub: Vec<u8>,
}

pub struct SrpSession {
    /// Session key K = H(S), 64 bytes.
    pub key: Vec<u8>,
    /// Client proof M1.
    pub m1: Vec<u8>,
    expected_m2: Vec<u8>,
}

impl SrpClient {
    pub fn new(a_bytes: &[u8; 32]) -> Self {
        let a = BigUint::from_bytes_be(a_bytes);
        let a_pub = g().modpow(&a, &n()).to_bytes_be();
        Self { a, a_pub }
    }

    pub fn process(&self, user: &[u8], pass: &[u8], salt: &[u8], b_pub: &[u8]) -> anyhow::Result<SrpSession> {
        let n = n();
        let b = BigUint::from_bytes_be(b_pub);
        anyhow::ensure!(&b % &n != BigUint::ZERO, "SRP: invalid server public key");
        let a_big = BigUint::from_bytes_be(&self.a_pub);

        let k = BigUint::from_bytes_be(&h(&[&n.to_bytes_be(), &pad(&g())]));
        let u = BigUint::from_bytes_be(&h(&[&pad(&a_big), &pad(&b)]));
        let inner = h(&[user, b":", pass]);
        let x = BigUint::from_bytes_be(&h(&[salt, &inner]));

        let kgx = (k * g().modpow(&x, &n)) % &n;
        let base = ((&b + &n) - kgx) % &n;
        let s = base.modpow(&(&self.a + u * x), &n);
        let key = h(&[&s.to_bytes_be()]);

        let hn = h(&[&n.to_bytes_be()]);
        let hg = h(&[&g().to_bytes_be()]);
        let hxor: Vec<u8> = hn.iter().zip(&hg).map(|(a, b)| a ^ b).collect();
        let m1 = h(&[&hxor, &h(&[user]), salt, &self.a_pub, b_pub, &key]);
        let expected_m2 = h(&[&self.a_pub, &m1, &key]);
        Ok(SrpSession { key, m1, expected_m2 })
    }
}

impl SrpSession {
    pub fn verify_server(&self, m2: &[u8]) -> bool {
        self.expected_m2 == m2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Server side computed independently, to check client and server agree.
    #[test]
    fn client_server_agree() {
        let n = n();
        let salt = [0xbeu8; 16];
        let (user, pass) = (b"Pair-Setup".as_slice(), b"1234".as_slice());
        let x = BigUint::from_bytes_be(&h(&[&salt, &h(&[user, b":", pass])]));
        let v = g().modpow(&x, &n);
        let bpriv = BigUint::from_bytes_be(&[0x42u8; 32]);
        let k = BigUint::from_bytes_be(&h(&[&n.to_bytes_be(), &pad(&g())]));
        let bpub = (&k * &v + g().modpow(&bpriv, &n)) % &n;

        let client = SrpClient::new(&[0x17u8; 32]);
        let sess = client.process(user, pass, &salt, &bpub.to_bytes_be()).unwrap();

        let a = BigUint::from_bytes_be(&client.a_pub);
        let u = BigUint::from_bytes_be(&h(&[&pad(&a), &pad(&bpub)]));
        let s = (a * v.modpow(&u, &n)).modpow(&bpriv, &n);
        assert_eq!(h(&[&s.to_bytes_be()]), sess.key);
        let m2 = h(&[&client.a_pub, &sess.m1, &sess.key]);
        assert!(sess.verify_server(&m2));
    }
}
