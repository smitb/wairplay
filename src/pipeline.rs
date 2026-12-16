//! Capture → encode on a dedicated thread, delivering access units to async code.

use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::sync::mpsc;

use crate::capture::video::FrameSource;
use crate::encode::{Config, Encoder, fit};
use crate::h264::AccessUnit;

#[derive(Clone, Debug)]
pub struct VideoOptions {
    pub fps: u32,
    pub bitrate_kbps: u32,
    pub max_height: u32,
    pub hardware: bool,
    pub vaapi_device: String,
}

pub struct Encoded {
    pub au: AccessUnit,
    pub captured: Instant,
    pub width: u32,
    pub height: u32,
}

/// Spawn the encode thread. Ends when the receiver is dropped or capture fails.
pub fn spawn_video(source: FrameSource, opts: VideoOptions) -> mpsc::Receiver<Result<Encoded>> {
    let (tx, rx) = mpsc::channel(4);
    std::thread::Builder::new()
        .name("encode".into())
        .spawn(move || {
            let result = run(source.clone(), opts, &tx);
            source.close();
            if let Err(e) = result {
                let _ = tx.blocking_send(Err(e));
            }
        })
        .expect("spawning encode thread");
    rx
}

fn run(source: FrameSource, opts: VideoOptions, tx: &mpsc::Sender<Result<Encoded>>) -> Result<()> {
    let mut enc: Option<(u32, u32, Encoder)> = None;
    let mut frames = 0u64;
    let mut stats_at = Instant::now();
    let interval = Duration::from_secs_f64(1.0 / opts.fps.max(1) as f64);
    let mut last_encode: Option<Instant> = None;
    loop {
        // Pace to the target frame rate; the capture slot keeps only the newest
        // frame, so waiting here never adds latency to what we do send.
        if let Some(t) = last_encode {
            let wait = interval.saturating_sub(t.elapsed());
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
        }
        let Some(frame) = source.next(Duration::from_secs(1))? else {
            if tx.is_closed() {
                return Ok(());
            }
            continue;
        };
        let size = (frame.width, frame.height);
        let mut new_encoder = false;
        if enc.as_ref().is_none_or(|(w, h, _)| (*w, *h) != size) {
            let (w, h) = fit(frame.width, frame.height, opts.max_height);
            let cfg = Config {
                width: w,
                height: h,
                fps: opts.fps,
                bitrate_kbps: opts.bitrate_kbps,
                gop: opts.fps * 2,
                hardware: opts.hardware,
                vaapi_device: opts.vaapi_device.clone(),
            };
            enc = Some((size.0, size.1, Encoder::new(cfg)?));
            new_encoder = true;
        }
        let (_, _, e) = enc.as_mut().unwrap();
        let t0 = Instant::now();
        last_encode = Some(t0);
        for pkt in e.encode(&frame, new_encoder)? {
            let au = AccessUnit::from_annexb(&pkt);
            let msg = Encoded { au, captured: frame.captured, width: e.cfg.width, height: e.cfg.height };
            if tx.blocking_send(Ok(msg)).is_err() {
                return Ok(());
            }
        }
        frames += 1;
        if stats_at.elapsed() >= Duration::from_secs(5) {
            tracing::debug!(
                "video: {:.1} fps, last encode {:.1} ms, capture→sent {:.1} ms",
                frames as f64 / stats_at.elapsed().as_secs_f64(),
                t0.elapsed().as_secs_f64() * 1e3,
                frame.captured.elapsed().as_secs_f64() * 1e3
            );
            frames = 0;
            stats_at = Instant::now();
        }
    }
}
