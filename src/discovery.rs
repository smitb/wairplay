//! mDNS discovery of AirPlay receivers (`_airplay._tcp`).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mdns_sd::{ServiceDaemon, ServiceEvent};

const SERVICE: &str = "_airplay._tcp.local.";

#[derive(Debug, Clone)]
pub struct Device {
    /// Instance name, e.g. "Living Room".
    pub name: String,
    pub addrs: Vec<IpAddr>,
    pub port: u16,
    pub txt: HashMap<String, String>,
}

impl Device {
    pub fn device_id(&self) -> Option<&str> {
        self.txt.get("deviceid").map(String::as_str)
    }

    pub fn model(&self) -> &str {
        self.txt.get("model").map(String::as_str).unwrap_or("?")
    }

    /// The 64-bit features bitmask. TXT carries it as "0xLOW,0xHIGH" or "0xLOW".
    pub fn features(&self) -> u64 {
        let Some(f) = self.txt.get("features") else { return 0 };
        let mut parts = f.split(',');
        let parse = |s: &str| u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        let lo = parts.next().map(parse).unwrap_or(0);
        let hi = parts.next().map(parse).unwrap_or(0);
        lo | (hi << 32)
    }

    pub fn has_feature(&self, bit: u32) -> bool {
        self.features() & (1u64 << bit) != 0
    }

    /// Preferred address: IPv4 first (receivers and their UDP ports behave best on v4).
    pub fn addr(&self) -> Option<IpAddr> {
        self.addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| self.addrs.first())
            .copied()
    }
}

/// Browse for `timeout` and return every receiver that resolved.
pub fn browse(timeout: Duration) -> Result<Vec<Device>> {
    browse_until(timeout, |_| false)
}

/// Browse until `timeout`, or until `done` returns true for a resolved receiver.
fn browse_until(timeout: Duration, mut done: impl FnMut(&Device) -> bool) -> Result<Vec<Device>> {
    let mdns = ServiceDaemon::new().context("starting mDNS daemon")?;
    let rx = mdns.browse(SERVICE).context("browsing _airplay._tcp")?;
    let deadline = Instant::now() + timeout;
    let mut found: HashMap<String, Device> = HashMap::new();

    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let full = info.get_fullname().to_string();
                let name = full.strip_suffix(&format!(".{SERVICE}")).unwrap_or(&full).to_string();
                let txt = info
                    .get_properties()
                    .iter()
                    .map(|p| (p.key().to_string(), p.val_str().to_string()))
                    .collect();
                let addrs = info.get_addresses().iter().map(|a| a.to_ip_addr()).collect();
                let dev = Device { name, addrs, port: info.get_port(), txt };
                let stop = done(&dev);
                found.insert(full, dev);
                if stop {
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let _ = mdns.shutdown();
    let mut v: Vec<_> = found.into_values().collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(v)
}

/// Find a receiver by (case-insensitive) name, device id, or IP address.
/// Returns as soon as an exact match answers; some receivers (Apple TVs in
/// standby) can take several seconds, so this waits at least 15 s for one.
pub fn find(query: &str, timeout: Duration) -> Result<Device> {
    let q = query.to_lowercase();
    let exact = |d: &Device| {
        d.name.to_lowercase() == q
            || d.device_id().is_some_and(|id| id.to_lowercase() == q)
            || d.addrs.iter().any(|a| a.to_string() == q)
    };
    let devices = browse_until(timeout.max(Duration::from_secs(15)), |d| exact(d))?;
    let hit = devices.iter().find(|d| exact(d));
    let hit = hit.or_else(|| devices.iter().find(|d| d.name.to_lowercase().contains(&q)));
    match hit {
        Some(d) => Ok(d.clone()),
        None => bail!("no AirPlay receiver matching {query:?} (found: {:?})",
            devices.iter().map(|d| &d.name).collect::<Vec<_>>()),
    }
}
