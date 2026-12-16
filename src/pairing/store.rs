//! Persistent pairing state in ~/.config/wairplay/.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::crypto::random;

/// Our long-term controller identity, shared across all receivers.
#[derive(Serialize, Deserialize)]
struct IdentityFile {
    pairing_id: String,
    secret_key: String,
}

pub struct Identity {
    pub pairing_id: String,
    pub key: SigningKey,
}

/// A receiver we completed pair-setup with.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PairedDevice {
    pub name: String,
    /// Identifier the receiver gave during pair-setup (M6).
    pub accessory_id: String,
    /// Receiver's Ed25519 long-term public key, hex.
    pub accessory_ltpk: String,
}

fn dir() -> Result<PathBuf> {
    let d = dirs::config_dir().context("no config directory")?.join("wairplay");
    fs::create_dir_all(&d)?;
    Ok(d)
}

fn write_private(path: &PathBuf, data: &[u8]) -> Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

pub fn identity() -> Result<Identity> {
    let path = dir()?.join("identity.json");
    if let Ok(s) = fs::read_to_string(&path) {
        let f: IdentityFile = serde_json::from_str(&s).context("parsing identity.json")?;
        let sk: [u8; 32] = hex::decode(&f.secret_key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("bad secret key length in identity.json"))?;
        return Ok(Identity { pairing_id: f.pairing_id, key: SigningKey::from_bytes(&sk) });
    }
    let sk = random::<32>();
    let pairing_id = uuid::Uuid::new_v4().to_string().to_uppercase();
    let f = IdentityFile { pairing_id: pairing_id.clone(), secret_key: hex::encode(sk) };
    write_private(&path, serde_json::to_string_pretty(&f)?.as_bytes())?;
    Ok(Identity { pairing_id, key: SigningKey::from_bytes(&sk) })
}

fn device_path(device_id: &str) -> Result<PathBuf> {
    let safe: String = device_id.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    Ok(dir()?.join(format!("device-{safe}.json")))
}

pub fn save_device(device_id: &str, d: &PairedDevice) -> Result<()> {
    write_private(&device_path(device_id)?, serde_json::to_string_pretty(d)?.as_bytes())
}

pub fn load_device(device_id: &str) -> Result<Option<PairedDevice>> {
    match fs::read_to_string(device_path(device_id)?) {
        Ok(s) => Ok(Some(serde_json::from_str(&s)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
