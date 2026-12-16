mod capture;
mod control;
mod crypto;
mod discovery;
mod encode;
mod events;
mod fairplay;
mod h264;
mod mirror;
mod pair_dialog;
mod pairing;
mod pipeline;
mod rtsp;
mod session;
mod timing;
mod tray;

use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    version,
    about = "Mirror a Wayland desktop to an AirPlay receiver",
    long_about = "Mirror a Wayland desktop to an AirPlay receiver.\n\nWithout a command, wairplay runs as a tray icon."
)]
struct Cli {
    /// Seconds to browse for receivers.
    #[arg(long, default_value_t = 5, global = true)]
    browse: u64,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run as a tray icon (the default).
    Tray,
    /// Pairing window, as opened by the tray.
    #[command(hide = true)]
    PairDialog {
        #[arg(long)]
        name: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        port: u16,
        addr: std::net::IpAddr,
    },
    /// List AirPlay receivers on the network.
    List {
        /// Also print all TXT records.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Pair with a receiver; it shows a PIN on screen that you type in here.
    Pair {
        /// Receiver name, device id or IP address.
        device: String,
    },
    /// Dump a receiver's /info (protocol debugging).
    Info { device: String },
    /// Mirror the desktop to a receiver.
    Mirror {
        /// Receiver name, device id or IP address.
        device: String,
        #[command(flatten)]
        video: VideoArgs,
        /// Extend the desktop: the receiver becomes a second (virtual) monitor.
        #[arg(long)]
        extend: bool,
        /// Don't send the desktop's audio.
        #[arg(long)]
        no_audio: bool,
        /// Audio playback delay on the receiver, in milliseconds.
        #[arg(long, default_value_t = 100)]
        audio_latency: u32,
    },
    /// Capture and encode the desktop into an H.264 file (no receiver needed).
    CaptureTest {
        #[arg(long, default_value = "capture.h264")]
        out: std::path::PathBuf,
        #[arg(long, default_value_t = 10)]
        seconds: u64,
        #[command(flatten)]
        video: VideoArgs,
    },
    /// Stream an Annex-B H.264 file (with AUD NALs) to a receiver, for testing.
    TestPattern {
        device: String,
        file: std::path::PathBuf,
        #[arg(long, default_value_t = 30)]
        fps: u32,
        #[arg(long, default_value_t = 20)]
        seconds: u64,
    },
}

#[derive(clap::Args, Clone)]
struct VideoArgs {
    /// Frames per second to capture and encode.
    #[arg(long, default_value_t = 30)]
    fps: u32,
    /// Video bitrate in kbit/s.
    #[arg(long, default_value_t = 8000)]
    bitrate: u32,
    /// Scale the picture down to at most this height.
    #[arg(long, default_value_t = 1080)]
    max_height: u32,
    /// Use the libx264 software encoder instead of VA-API.
    #[arg(long)]
    software: bool,
    /// VA-API render node.
    #[arg(long, default_value = "/dev/dri/renderD128")]
    vaapi_device: String,
}

impl VideoArgs {
    fn options(&self) -> pipeline::VideoOptions {
        pipeline::VideoOptions {
            fps: self.fps,
            bitrate_kbps: self.bitrate,
            max_height: self.max_height,
            hardware: !self.software,
            vaapi_device: self.vaapi_device.clone(),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let timeout = Duration::from_secs(cli.browse);

    match cli.cmd.unwrap_or(Cmd::Tray) {
        Cmd::Tray => tray::run(control::MirrorOptions::default()).await,
        Cmd::PairDialog { name, id, port, addr } => {
            let txt = [("deviceid".to_string(), id)].into_iter().collect();
            let dev = discovery::Device { name, addrs: vec![addr], port, txt };
            if pair_dialog::run(dev)? { Ok(()) } else { std::process::exit(1) }
        }
        Cmd::List { verbose } => cmd_list(timeout, verbose).await,
        Cmd::Pair { device } => cmd_pair(device, timeout).await,
        Cmd::Info { device } => cmd_info(device, timeout).await,
        Cmd::Mirror { device, video, extend, no_audio, audio_latency } => cmd_mirror(device, timeout, video, extend, !no_audio, audio_latency).await,
        Cmd::CaptureTest { out, seconds, video } => cmd_capture_test(out, seconds, video).await,
        Cmd::TestPattern { device, file, fps, seconds } => cmd_test_pattern(device, timeout, file, fps, seconds).await,
    }
}

async fn cmd_list(timeout: Duration, verbose: bool) -> Result<()> {
    let devices = tokio::task::spawn_blocking(move || discovery::browse(timeout)).await??;
    if devices.is_empty() {
        println!("No AirPlay receivers found.");
    }
    for d in devices {
        let paired = pairing::store::load_device(&device_key(&d))?.is_some();
        println!(
            "{}  [{}]  {}:{}  id={}{}",
            d.name,
            d.model(),
            d.addr().map(|a| a.to_string()).unwrap_or_default(),
            d.port,
            d.device_id().unwrap_or("?"),
            if paired { "  (paired)" } else { "" }
        );
        if verbose {
            let mut kv: Vec<_> = d.txt.iter().collect();
            kv.sort();
            for (k, v) in kv {
                println!("    {k}={v}");
            }
        }
    }
    Ok(())
}

use control::{device_key, find, open};

async fn cmd_pair(query: String, timeout: Duration) -> Result<()> {
    let dev = find(query, timeout).await?;
    let mut conn = control::begin_pairing(&dev).await?;
    eprint!("Enter the PIN shown on {}: ", dev.name);
    let pin = tokio::task::spawn_blocking(|| {
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).map(|_| s.trim().to_string())
    })
    .await??;
    control::finish_pairing(&mut conn, &dev, &pin).await?;
    println!("Paired with {}.", dev.name);
    Ok(())
}

async fn cmd_info(query: String, timeout: Duration) -> Result<()> {
    let dev = find(query, timeout).await?;
    let (mut conn, _) = open(&dev).await?;
    let resp = conn.request("GET", "/info", None, &[], &[]).await?.ok()?;
    println!("{}", rtsp::plist_xml(&resp.plist()?));
    Ok(())
}

async fn cmd_test_pattern(query: String, timeout: Duration, file: std::path::PathBuf, fps: u32, seconds: u64) -> Result<()> {
    let data = std::fs::read(&file)?;
    let aus = h264::split_access_units(&data);
    anyhow::ensure!(!aus.is_empty(), "no access units in {}", file.display());
    let dev = find(query, timeout).await?;
    let id = pairing::store::identity()?;
    let (conn, shared) = open(&dev).await?;
    let mut sess = session::Session::start(conn, shared, &id.pairing_id).await?;
    tracing::info!("mirroring to {} ({} mode)", dev.name, sess.mode());
    let mut video = sess.open_video(1920, 1080).await?;

    let mut tick = tokio::time::interval(Duration::from_secs_f64(1.0 / fps as f64));
    let mut fb = tokio::time::interval(Duration::from_secs(2));
    let end = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut i = 0usize;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                video.send(&aus[i % aus.len()], timing::media_now()).await?;
                i += 1;
            }
            _ = fb.tick() => sess.feedback().await?,
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep_until(end) => break,
        }
    }
    tracing::info!("sent {i} frames; tearing down");
    sess.teardown().await
}

async fn cmd_capture_test(out: std::path::PathBuf, seconds: u64, video: VideoArgs) -> Result<()> {
    let (cast, mut rx) = control::start_capture(&video.options(), false).await?;
    let mut file = std::fs::File::create(&out)?;
    let end = tokio::time::Instant::now() + Duration::from_secs(seconds);
    let mut n = 0;
    loop {
        tokio::select! {
            m = rx.recv() => {
                let Some(m) = m else { break };
                let e = m?;
                use std::io::Write;
                for nal in e.au.sps.iter().chain(e.au.pps.iter()).chain(e.au.nals.iter()) {
                    file.write_all(&[0, 0, 0, 1])?;
                    file.write_all(nal)?;
                }
                n += 1;
            }
            _ = tokio::time::sleep_until(end) => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    cast.close().await;
    println!("wrote {n} frames to {}", out.display());
    Ok(())
}

async fn cmd_mirror(query: String, timeout: Duration, video: VideoArgs, extend: bool, audio: bool, audio_latency: u32) -> Result<()> {
    let dev = find(query, timeout).await?;
    let opts = control::MirrorOptions { video: video.options(), audio, audio_latency_ms: audio_latency, extend };
    let stop = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let name = dev.name.clone();
    let result = control::mirror(&dev, &opts, stop, |mode| {
        let what = if extend { "Extending the desktop to" } else { "Mirroring to" };
        println!("{what} {name} ({mode} mode). Press Ctrl-C to stop.")
    }).await;
    if let Err(e) = &result {
        eprintln!("Stopping: {e:#}");
    }
    result
}
