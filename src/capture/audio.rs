//! PipeWire capture of what the desktop plays (the default sink's monitor),
//! as interleaved S16LE stereo at 44.1 kHz; PipeWire resamples as needed.

use std::time::Instant;

use anyhow::{Result, anyhow};
use pipewire as pw;
use pw::spa;
use tokio::sync::mpsc;

pub const RATE: u32 = 44_100;
pub const CHANNELS: u32 = 2;

pub struct Chunk {
    /// Interleaved stereo samples.
    pub samples: Vec<i16>,
    /// When the buffer arrived (≈ capture time of its last sample).
    pub at: Instant,
}

/// Start capturing on a thread; chunks arrive on the returned channel.
pub fn start() -> Result<mpsc::Receiver<Chunk>> {
    let (tx, rx) = mpsc::channel(64);
    std::thread::Builder::new().name("pw-audio".into()).spawn(move || {
        if let Err(e) = run(tx) {
            tracing::warn!("audio capture failed: {e:#}");
        }
    })?;
    Ok(rx)
}

fn run(tx: mpsc::Sender<Chunk>) -> Result<()> {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None)?;
    // Leave the loop once the receiver is dropped.
    let watch = (mainloop.clone(), tx.clone());
    let timer = mainloop.loop_().add_timer(move |_| {
        if watch.1.is_closed() {
            watch.0.quit();
        }
    });
    timer
        .update_timer(Some(std::time::Duration::from_millis(200)), Some(std::time::Duration::from_millis(200)))
        .into_result()?;
    let context = pw::context::ContextBox::new(mainloop.loop_(), None)?;
    let core = context.connect(None)?;
    let stream = pw::stream::StreamBox::new(
        &core,
        "wairplay-audio",
        pw::properties::properties! {
            *pw::keys::MEDIA_TYPE => "Audio",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Music",
            *pw::keys::STREAM_CAPTURE_SINK => "true",
            *pw::keys::NODE_LATENCY => "441/44100",
        },
    )?;

    let _listener = stream
        .add_local_listener_with_user_data(())
        .state_changed(|_, _, old, new| tracing::debug!("pipewire audio: {old:?} -> {new:?}"))
        .process(move |stream, _| {
            let Some(mut buffer) = stream.dequeue_buffer() else { return };
            let datas = buffer.datas_mut();
            let Some(d) = datas.first_mut() else { return };
            let size = d.chunk().size() as usize;
            let Some(bytes) = d.data() else { return };
            let bytes = &bytes[..size.min(bytes.len())];
            let samples: Vec<i16> = bytes.chunks_exact(2).map(|b| i16::from_le_bytes([b[0], b[1]])).collect();
            if samples.is_empty() {
                return;
            }
            // Drop audio rather than block the realtime thread if the sender lags.
            let _ = tx.try_send(Chunk { samples, at: Instant::now() });
        })
        .register()?;

    let mut info = spa::param::audio::AudioInfoRaw::new();
    info.set_format(spa::param::audio::AudioFormat::S16LE);
    info.set_rate(RATE);
    info.set_channels(CHANNELS);
    let mut pos = [0u32; spa::param::audio::MAX_CHANNELS];
    pos[0] = spa::sys::SPA_AUDIO_CHANNEL_FL;
    pos[1] = spa::sys::SPA_AUDIO_CHANNEL_FR;
    info.set_position(pos);
    let obj = spa::pod::Object {
        type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
        id: spa::param::ParamType::EnumFormat.as_raw(),
        properties: info.into(),
    };
    let values: Vec<u8> = spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(obj),
    )
    .map_err(|e| anyhow!("serializing audio format: {e:?}"))?
    .0
    .into_inner();
    let mut params = [spa::pod::Pod::from_bytes(&values).ok_or_else(|| anyhow!("bad audio format pod"))?];
    stream.connect(
        spa::utils::Direction::Input,
        None,
        pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS | pw::stream::StreamFlags::RT_PROCESS,
        &mut params,
    )?;
    mainloop.run();
    Ok(())
}
