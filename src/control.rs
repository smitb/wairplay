//! Connecting to receivers and running a mirroring session; shared by the CLI
//! and the tray.

use std::future::Future;
use std::time::Duration;

use anyhow::{Result, anyhow};

use crate::{capture, discovery, pairing, pipeline, rtsp, session, timing};

#[derive(Clone)]
pub struct MirrorOptions {
    pub video: pipeline::VideoOptions,
    pub audio: bool,
    pub audio_latency_ms: u32,
    /// Extend the desktop with a virtual monitor instead of mirroring.
    pub extend: bool,
}

impl Default for MirrorOptions {
    fn default() -> Self {
        Self {
            video: pipeline::VideoOptions {
                fps: 30,
                bitrate_kbps: 8000,
                max_height: 1080,
                hardware: true,
                vaapi_device: "/dev/dri/renderD128".into(),
            },
            audio: true,
            audio_latency_ms: 100,
            extend: false,
        }
    }
}

pub async fn find(query: String, timeout: Duration) -> Result<discovery::Device> {
    tokio::task::spawn_blocking(move || discovery::find(&query, timeout)).await?
}

pub async fn browse(timeout: Duration) -> Result<Vec<discovery::Device>> {
    tokio::task::spawn_blocking(move || discovery::browse(timeout)).await?
}

/// The key a pairing is stored under.
pub fn device_key(dev: &discovery::Device) -> String {
    dev.device_id().unwrap_or(&dev.name).to_string()
}

pub fn is_paired(dev: &discovery::Device) -> bool {
    pairing::store::load_device(&device_key(dev)).ok().flatten().is_some()
}

pub async fn connect(dev: &discovery::Device) -> Result<rtsp::Conn> {
    let ip = dev.addr().ok_or_else(|| anyhow!("{} has no address", dev.name))?;
    rtsp::Conn::connect(std::net::SocketAddr::new(ip, dev.port)).await
}

/// Connect to a receiver: pair-verified if we're paired with it, otherwise plain
/// (only receivers that don't require pairing accept that).
pub async fn open(dev: &discovery::Device) -> Result<(rtsp::Conn, Option<[u8; 32]>)> {
    let id = pairing::store::identity()?;
    let mut conn = connect(dev).await?;
    match pairing::store::load_device(&device_key(dev))? {
        Some(paired) => {
            let v = pairing::pair_verify(&mut conn, &id, &paired).await?;
            Ok((conn, Some(v.shared_secret)))
        }
        None => {
            tracing::info!("not paired with {}; trying without pairing", dev.name);
            Ok((conn, None))
        }
    }
}

/// Start pairing: the receiver shows a PIN. Finish with [`finish_pairing`].
pub async fn begin_pairing(dev: &discovery::Device) -> Result<rtsp::Conn> {
    let mut conn = connect(dev).await?;
    pairing::pin_start(&mut conn).await?;
    Ok(conn)
}

pub async fn finish_pairing(conn: &mut rtsp::Conn, dev: &discovery::Device, pin: &str) -> Result<()> {
    let id = pairing::store::identity()?;
    let paired = pairing::pair_setup(conn, &id, pin.trim(), &dev.name).await?;
    pairing::store::save_device(&device_key(dev), &paired)
}

/// Size of the virtual monitor in extend mode: 1080p, what Apple TVs show natively.
pub const EXTEND_SIZE: (u32, u32) = (1920, 1080);

pub async fn start_capture(
    video: &pipeline::VideoOptions,
    extend: bool,
) -> Result<(capture::portal::ScreenCast, tokio::sync::mpsc::Receiver<Result<pipeline::Encoded>>)> {
    let source = if extend { capture::portal::Source::Virtual } else { capture::portal::Source::Monitor };
    let cast = capture::portal::open(source).await?;
    tracing::info!("screen cast ({source:?}): PipeWire node {} size {:?}", cast.node_id, cast.size);
    let fd = cast.fd.try_clone()?;
    let frames = capture::video::start(fd, cast.node_id, video.fps, EXTEND_SIZE, cast.cursor_metadata)?;
    let rx = pipeline::spawn_video(frames, video.clone());
    Ok((cast, rx))
}

/// Mirror the desktop to `dev` until `stop` completes (→ Ok) or something
/// fails (→ Err). `started` is called once the receiver accepted the stream.
pub async fn mirror(
    dev: &discovery::Device,
    opts: &MirrorOptions,
    stop: impl Future<Output = ()>,
    started: impl FnOnce(&str),
) -> Result<()> {
    let (cast, rx) = start_capture(&opts.video, opts.extend).await?;
    let result = stream_to(dev, opts, rx, stop, started).await;
    cast.close().await;
    result
}

async fn stream_to(
    dev: &discovery::Device,
    opts: &MirrorOptions,
    mut rx: tokio::sync::mpsc::Receiver<Result<pipeline::Encoded>>,
    stop: impl Future<Output = ()>,
    started: impl FnOnce(&str),
) -> Result<()> {
    let id = pairing::store::identity()?;
    let (conn, shared) = open(dev).await?;
    let mut sess = session::Session::start(conn, shared, &id.pairing_id).await?;
    let mut stream = sess.open_video(1920, 1080).await?;
    let (mut audio_out, mut audio_in) = if opts.audio {
        match sess.open_audio(opts.audio_latency_ms).await {
            Ok(a) => (Some(a), Some(capture::audio::start()?)),
            Err(e) => {
                tracing::warn!("audio disabled: {e:#}");
                (None, None)
            }
        }
    } else {
        (None, None)
    };
    started(sess.mode());

    tokio::pin!(stop);
    let mut feedback = tokio::time::interval(Duration::from_secs(2));
    let mut idle = tokio::time::interval(Duration::from_secs(1));
    let mut last_sent = tokio::time::Instant::now();
    let result: Result<()> = loop {
        tokio::select! {
            m = rx.recv() => {
                let e = match m {
                    Some(Ok(e)) => e,
                    Some(Err(e)) => break Err(e),
                    None => break Err(anyhow!("capture ended")),
                };
                stream.set_size(e.width, e.height);
                if let Err(e) = stream.send(&e.au, timing::media_ts(e.captured)).await {
                    break Err(e.context("sending video"));
                }
                last_sent = tokio::time::Instant::now();
            }
            Some(chunk) = async { audio_in.as_mut()?.recv().await }, if audio_in.is_some() => {
                if let Some(a) = audio_out.as_mut()
                    && let Err(e) = a.push(chunk).await
                {
                    tracing::warn!("audio: {e:#}; disabling audio");
                    audio_out = None;
                    audio_in = None;
                }
            }
            _ = feedback.tick() => {
                if let Err(e) = sess.feedback().await {
                    break Err(e.context("keep-alive"));
                }
            }
            _ = idle.tick() => {
                if stream.is_closed()
                    || (last_sent.elapsed() >= Duration::from_secs(1) && stream.heartbeat().await.is_err())
                {
                    break Err(anyhow!("the receiver closed the video stream"));
                }
            }
            _ = &mut stop => break Ok(()),
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(3), sess.teardown()).await;
    result
}
