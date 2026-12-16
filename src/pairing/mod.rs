//! HomeKit-style pairing used by AirPlay 2 receivers.

pub mod srp;
pub mod store;
pub mod tlv;

use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::{HapCipher, hkdf_sha512, label_nonce, open, random, seal};
use crate::rtsp::Conn;
use store::{Identity, PairedDevice};

const OCTET: &str = "application/octet-stream";

async fn exchange(conn: &mut Conn, uri: &str, body: &[u8], hkp: &str) -> Result<std::collections::BTreeMap<u8, Vec<u8>>> {
    let resp = conn
        .request("POST", uri, Some(OCTET), body, &[("X-Apple-HKP", hkp), ("Connection", "keep-alive")])
        .await?;
    if resp.status != 200 {
        bail!("{uri}: receiver answered {} {}", resp.status, resp.reason);
    }
    let m = tlv::decode(&resp.body);
    if let Some(e) = m.get(&tlv::ERROR) {
        let what = match e.first() {
            Some(2) => "authentication failed (wrong PIN?)",
            Some(3) => "too many attempts, wait and retry",
            Some(4) => "unknown peer (pair again with `wairplay pair`)",
            Some(5) => "maximum number of peers reached",
            Some(6) => "too many failed attempts",
            Some(7) => "receiver is busy pairing with someone else",
            _ => "unknown error",
        };
        bail!("{uri}: pairing error {e:?}: {what}");
    }
    Ok(m)
}

fn get<'a>(m: &'a std::collections::BTreeMap<u8, Vec<u8>>, t: u8) -> Result<&'a [u8]> {
    m.get(&t).map(Vec::as_slice).ok_or_else(|| anyhow!("pairing reply lacks TLV type {t}"))
}

/// Ask the receiver to show a PIN on screen.
pub async fn pin_start(conn: &mut Conn) -> Result<()> {
    conn.request("POST", "/pair-pin-start", None, &[], &[]).await?.ok()?;
    Ok(())
}

/// Full pair-setup (M1..M6) with a PIN. Returns the receiver's identity to store.
pub async fn pair_setup(conn: &mut Conn, id: &Identity, pin: &str, name: &str) -> Result<PairedDevice> {
    let hkp = "3";
    // M1 -> M2
    let m2 = exchange(conn, "/pair-setup", &tlv::encode(&[(tlv::METHOD, &[0]), (tlv::STATE, &[1])]), hkp).await?;
    let salt = get(&m2, tlv::SALT)?;
    let b_pub = get(&m2, tlv::PUBLIC_KEY)?;

    // M3 -> M4
    let client = srp::SrpClient::new(&random::<32>());
    let sess = client.process(b"Pair-Setup", pin.as_bytes(), salt, b_pub)?;
    let m3 = tlv::encode(&[(tlv::STATE, &[3]), (tlv::PUBLIC_KEY, &client.a_pub), (tlv::PROOF, &sess.m1)]);
    let m4 = exchange(conn, "/pair-setup", &m3, hkp).await?;
    if !sess.verify_server(get(&m4, tlv::PROOF)?) {
        bail!("receiver's SRP proof did not verify");
    }

    // M5 -> M6
    let enc_key = hkdf_sha512(&sess.key, b"Pair-Setup-Encrypt-Salt", b"Pair-Setup-Encrypt-Info");
    let device_x = hkdf_sha512(&sess.key, b"Pair-Setup-Controller-Sign-Salt", b"Pair-Setup-Controller-Sign-Info");
    let ltpk = id.key.verifying_key().to_bytes();
    let mut info = device_x.to_vec();
    info.extend_from_slice(id.pairing_id.as_bytes());
    info.extend_from_slice(&ltpk);
    let sig = id.key.sign(&info).to_bytes();
    let sub = tlv::encode(&[(tlv::IDENTIFIER, id.pairing_id.as_bytes()), (tlv::PUBLIC_KEY, &ltpk), (tlv::SIGNATURE, &sig)]);
    let enc = seal(&enc_key, &label_nonce(b"PS-Msg05"), &[], &sub);
    let m6 = exchange(conn, "/pair-setup", &tlv::encode(&[(tlv::STATE, &[5]), (tlv::ENCRYPTED_DATA, &enc)]), hkp).await?;

    let plain = open(&enc_key, &label_nonce(b"PS-Msg06"), &[], get(&m6, tlv::ENCRYPTED_DATA)?)
        .context("decrypting pair-setup M6")?;
    let sub = tlv::decode(&plain);
    let acc_id = get(&sub, tlv::IDENTIFIER)?;
    let acc_ltpk = get(&sub, tlv::PUBLIC_KEY)?;
    let acc_sig = get(&sub, tlv::SIGNATURE)?;

    let acc_x = hkdf_sha512(&sess.key, b"Pair-Setup-Accessory-Sign-Salt", b"Pair-Setup-Accessory-Sign-Info");
    let mut ainfo = acc_x.to_vec();
    ainfo.extend_from_slice(acc_id);
    ainfo.extend_from_slice(acc_ltpk);
    verifying_key(acc_ltpk)?
        .verify(&ainfo, &signature(acc_sig)?)
        .context("receiver's pair-setup signature is invalid")?;

    Ok(PairedDevice {
        name: name.to_string(),
        accessory_id: String::from_utf8_lossy(acc_id).to_string(),
        accessory_ltpk: hex::encode(acc_ltpk),
    })
}

fn verifying_key(b: &[u8]) -> Result<VerifyingKey> {
    let arr: [u8; 32] = b.try_into().map_err(|_| anyhow!("bad Ed25519 key length"))?;
    Ok(VerifyingKey::from_bytes(&arr)?)
}

fn signature(b: &[u8]) -> Result<Signature> {
    let arr: [u8; 64] = b.try_into().map_err(|_| anyhow!("bad signature length"))?;
    Ok(Signature::from_bytes(&arr))
}

/// Result of pair-verify: the X25519 shared secret (used for the control channel
/// and for deriving stream keys).
pub struct Verified {
    pub shared_secret: [u8; 32],
}

/// Pair-verify (M1..M4) and switch the connection to the encrypted channel.
pub async fn pair_verify(conn: &mut Conn, id: &Identity, dev: &PairedDevice) -> Result<Verified> {
    let hkp = "3";
    let secret = StaticSecret::from(random::<32>());
    let our_pub = PublicKey::from(&secret);

    let m2 = exchange(conn, "/pair-verify", &tlv::encode(&[(tlv::STATE, &[1]), (tlv::PUBLIC_KEY, our_pub.as_bytes())]), hkp).await?;
    let their_pub: [u8; 32] = get(&m2, tlv::PUBLIC_KEY)?.try_into().map_err(|_| anyhow!("bad X25519 key"))?;
    let shared = secret.diffie_hellman(&PublicKey::from(their_pub)).to_bytes();
    let key = hkdf_sha512(&shared, b"Pair-Verify-Encrypt-Salt", b"Pair-Verify-Encrypt-Info");

    let plain = open(&key, &label_nonce(b"PV-Msg02"), &[], get(&m2, tlv::ENCRYPTED_DATA)?)
        .context("decrypting pair-verify M2")?;
    let sub = tlv::decode(&plain);
    let acc_id = get(&sub, tlv::IDENTIFIER)?;
    if acc_id != dev.accessory_id.as_bytes() {
        bail!("receiver identity changed; run `wairplay pair` again");
    }
    let mut info = their_pub.to_vec();
    info.extend_from_slice(acc_id);
    info.extend_from_slice(our_pub.as_bytes());
    verifying_key(&hex::decode(&dev.accessory_ltpk)?)?
        .verify(&info, &signature(get(&sub, tlv::SIGNATURE)?)?)
        .context("receiver's pair-verify signature is invalid")?;

    let mut info = our_pub.as_bytes().to_vec();
    info.extend_from_slice(id.pairing_id.as_bytes());
    info.extend_from_slice(&their_pub);
    let sig = id.key.sign(&info).to_bytes();
    let sub = tlv::encode(&[(tlv::IDENTIFIER, id.pairing_id.as_bytes()), (tlv::SIGNATURE, &sig)]);
    let enc = seal(&key, &label_nonce(b"PV-Msg03"), &[], &sub);
    exchange(conn, "/pair-verify", &tlv::encode(&[(tlv::STATE, &[3]), (tlv::ENCRYPTED_DATA, &enc)]), hkp).await?;

    conn.enable_encryption(HapCipher::new(&shared));
    Ok(Verified { shared_secret: shared })
}
