//! An AirPlay screen-mirroring session.
//!
//! Two security modes, picked by whether the control connection was pair-verified:
//!
//! * **HomeKit** (Apple TV and other AirPlay 2 receivers that require pairing):
//!   no FairPlay. Video frames are sealed with ChaCha20-Poly1305 using
//!   HKDF-SHA512(pair-verify secret, "DataStream-Salt<streamConnectionID>",
//!   "DataStream-Output-Encryption-Key"), the 128-byte header as AAD.
//! * **FairPlay** (receivers that don't pair, e.g. UxPlay): FairPlay v2 handshake,
//!   a wrapped media key in SETUP (`ekey`/`eiv`), AES-128-CTR video keyed via
//!   SHA-512("AirPlayStreamKey<id>" || key).
//!
//! Request order follows what an iPhone does: session SETUP, RECORD, stream SETUP.

use std::net::SocketAddr;

use anyhow::{Context, Result, anyhow};
use plist::{Dictionary, Value};

use crate::mirror::video::{Protection, VideoStream, datastream_key, stream_key_iv};
use crate::rtsp::{Conn, Response, to_bplist};
use crate::timing::TimingServer;

enum Security {
    HomeKit { shared_secret: [u8; 32] },
    FairPlay { media_key: [u8; 16] },
}

pub struct Session {
    pub conn: Conn,
    uri: String,
    _timing: TimingServer,
    pub video_addr: SocketAddr,
    pub stream_connection_id: u64,
    security: Security,
}

fn int(v: u64) -> Value {
    Value::Integer(v.into())
}

fn our_mac(pairing_id: &str) -> String {
    use sha2::Digest;
    let h = sha2::Sha512::digest(pairing_id.as_bytes());
    // Locally administered unicast address derived from our identity.
    let b = [(h[0] & 0xfc) | 0x02, h[1], h[2], h[3], h[4], h[5]];
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(":")
}

async fn setup(conn: &mut Conn, uri: &str, body: Dictionary) -> Result<Dictionary> {
    let raw = to_bplist(&Value::Dictionary(body))?;
    let r: Response = conn
        .request("SETUP", uri, Some("application/x-apple-binary-plist"), &raw, &[])
        .await?
        .ok()
        .context("SETUP refused")?;
    r.plist()?.into_dictionary().ok_or_else(|| anyhow!("SETUP reply is not a dictionary"))
}

impl Session {
    /// `shared_secret`: the pair-verify secret if the connection is paired (HomeKit
    /// mode); `None` for receivers that don't pair (FairPlay mode).
    pub async fn start(mut conn: Conn, shared_secret: Option<[u8; 32]>, pairing_id: &str) -> Result<Self> {
        let timing = TimingServer::start().await?;
        let session_id: u32 = u32::from_le_bytes(crate::crypto::random::<4>());
        let uri = format!("rtsp://{}/{}", conn.local.ip(), session_id);
        let mac = our_mac(pairing_id);

        let mut s = Dictionary::new();
        let security = match shared_secret {
            Some(shared_secret) => Security::HomeKit { shared_secret },
            None => {
                let fp = crate::fairplay::FairPlay::handshake(&mut conn).await.context("FairPlay handshake")?;
                let media_key = crate::crypto::random::<16>();
                s.insert("ekey".into(), Value::Data(fp.wrap_key(&media_key).to_vec()));
                s.insert("eiv".into(), Value::Data(crate::crypto::random::<16>().to_vec()));
                s.insert("et".into(), int(32));
                Security::FairPlay { media_key }
            }
        };

        // Field set follows what an iPhone sends for screen mirroring.
        s.insert("deviceID".into(), mac.clone().into());
        s.insert("macAddress".into(), mac.into());
        s.insert("model".into(), "Mac14,2".into());
        s.insert("name".into(), hostname().into());
        s.insert("osName".into(), "macOS".into());
        s.insert("osVersion".into(), "27.2".into());
        s.insert("osBuildVersion".into(), "26C5".into());
        s.insert("sourceVersion".into(), "1005.13.1".into());
        s.insert("sessionUUID".into(), uuid::Uuid::new_v4().to_string().to_uppercase().into());
        s.insert("sessionCorrelationUUID".into(), uuid::Uuid::new_v4().to_string().to_uppercase().into());
        s.insert("updateSessionRequest".into(), false.into());
        s.insert("combinedGetInfoWithControlSetup".into(), true.into());
        s.insert("timingProtocol".into(), "NTP".into());
        s.insert("timingPort".into(), int(timing.port as u64));
        s.insert("isScreenMirroringSession".into(), true.into());
        s.insert("statsCollectionEnabled".into(), false.into());
        let reply = setup(&mut conn, &uri, s).await?;
        tracing::debug!("session SETUP reply: {reply:?}");
        if let (Security::HomeKit { shared_secret }, Some(port)) =
            (&security, reply.get("eventPort").and_then(Value::as_unsigned_integer).filter(|p| *p != 0))
        {
            crate::events::start(SocketAddr::new(conn.peer.ip(), port as u16), *shared_secret).await?;
        }

        conn.request("RECORD", &uri, None, &[], &[]).await?.ok().context("RECORD refused")?;

        let stream_connection_id = u64::from_le_bytes(crate::crypto::random::<8>()) >> 1;
        let mut st = Dictionary::new();
        st.insert("type".into(), int(110));
        st.insert("streamConnectionID".into(), int(stream_connection_id));
        st.insert("latencyMs".into(), int(100));
        st.insert(
            "timestampInfo".into(),
            Value::Array(
                ["SubSu", "BePxT", "AfPxT", "BefEn", "EmEnc"]
                    .iter()
                    .map(|n| {
                        let mut d = Dictionary::new();
                        d.insert("name".into(), (*n).into());
                        Value::Dictionary(d)
                    })
                    .collect(),
            ),
        );
        let mut top = Dictionary::new();
        top.insert("streams".into(), Value::Array(vec![Value::Dictionary(st)]));
        let reply = setup(&mut conn, &uri, top).await?;
        tracing::debug!("stream SETUP reply: {reply:?}");
        let port = reply
            .get("streams")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find_map(|s| s.as_dictionary()?.get("dataPort")?.as_unsigned_integer()))
            .ok_or_else(|| anyhow!("stream SETUP reply has no dataPort"))?;
        let video_addr = SocketAddr::new(conn.peer.ip(), port as u16);

        Ok(Self { conn, uri, _timing: timing, video_addr, stream_connection_id, security })
    }

    pub fn mode(&self) -> &'static str {
        match self.security {
            Security::HomeKit { .. } => "HomeKit",
            Security::FairPlay { .. } => "FairPlay",
        }
    }

    /// Open the video data connection.
    pub async fn open_video(&self, width: u32, height: u32) -> Result<VideoStream> {
        let prot = match &self.security {
            Security::HomeKit { shared_secret } => Protection::ChaCha {
                key: datastream_key(shared_secret, self.stream_connection_id),
                counter: 0,
            },
            Security::FairPlay { media_key } => {
                let (k, iv) = stream_key_iv(media_key, self.stream_connection_id);
                Protection::aes_ctr(k, iv)
            }
        };
        VideoStream::connect(self.video_addr, prot, width, height).await
    }

    /// Add the audio stream (HomeKit mode only): 44.1 kHz 16-bit stereo PCM over RTP.
    pub async fn open_audio(&mut self, latency_ms: u32) -> Result<crate::mirror::audio::AudioStream> {
        let Security::HomeKit { .. } = self.security else {
            anyhow::bail!("audio is only implemented for paired (HomeKit) receivers");
        };
        let control = tokio::net::UdpSocket::bind(if self.conn.peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
        let shk = crate::crypto::random::<32>();
        let stream_id = u64::from_le_bytes(crate::crypto::random::<8>()) >> 1;
        let latency = (crate::capture::audio::RATE * latency_ms / 1000) as u64;
        let mut st = Dictionary::new();
        st.insert("type".into(), int(96));
        st.insert("ct".into(), int(1)); // linear PCM
        st.insert("audioFormat".into(), int(0x800)); // 44100 Hz / 16 bit / stereo
        st.insert("spf".into(), int(crate::mirror::audio::FRAMES_PER_PACKET as u64));
        st.insert("sr".into(), int(crate::capture::audio::RATE as u64));
        st.insert("shk".into(), Value::Data(shk.to_vec()));
        st.insert("controlPort".into(), int(control.local_addr()?.port() as u64));
        st.insert("latencyMin".into(), int(latency));
        st.insert("latencyMax".into(), int(latency * 4));
        st.insert("audioMode".into(), "default".into());
        st.insert("isMedia".into(), true.into());
        st.insert("usingScreen".into(), true.into());
        st.insert("supportsDynamicStreamID".into(), false.into());
        st.insert("streamConnectionID".into(), int(stream_id));
        let mut top = Dictionary::new();
        top.insert("streams".into(), Value::Array(vec![Value::Dictionary(st)]));
        let reply = setup(&mut self.conn, &self.uri, top).await?;
        tracing::debug!("audio SETUP reply: {reply:?}");
        let s = reply
            .get("streams")
            .and_then(Value::as_array)
            .and_then(|a| a.iter().find_map(|s| s.as_dictionary().filter(|d| d.get("type").and_then(Value::as_unsigned_integer) == Some(96))))
            .ok_or_else(|| anyhow!("audio SETUP reply has no type 96 stream"))?;
        let port = |k: &str| s.get(k).and_then(Value::as_unsigned_integer).ok_or_else(|| anyhow!("audio SETUP reply lacks {k}"));
        let data = SocketAddr::new(self.conn.peer.ip(), port("dataPort")? as u16);
        let ctrl = SocketAddr::new(self.conn.peer.ip(), port("controlPort")? as u16);
        crate::mirror::audio::AudioStream::connect(data, control, ctrl, shk, stream_id as u32, latency_ms).await
    }

    /// Keep-alive; receivers end the session if these stop.
    pub async fn feedback(&mut self) -> Result<()> {
        self.conn.request("POST", "/feedback", None, &[], &[]).await?;
        Ok(())
    }

    pub async fn teardown(mut self) -> Result<()> {
        self.conn.request("TEARDOWN", &self.uri, None, &[], &[]).await?;
        Ok(())
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "wairplay".into())
}
