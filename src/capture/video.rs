//! PipeWire video capture of a portal ScreenCast node. Runs its own PipeWire
//! main loop on a thread and publishes only the most recent frame, so a slow
//! consumer never builds up latency.

use std::os::fd::OwnedFd;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use pipewire as pw;
use pw::spa;
use pw::spa::param::video::VideoFormat;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Bgrx,
    Bgra,
    Rgbx,
    Rgba,
}

#[derive(Clone)]
pub struct Frame {
    pub data: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub format: PixelFormat,
    pub captured: Instant,
}

#[derive(Default)]
struct Slot {
    frame: Option<Frame>,
    error: Option<String>,
    closed: bool,
}

/// Handle to the latest captured frame.
#[derive(Clone)]
pub struct FrameSource {
    inner: Arc<(Mutex<Slot>, Condvar)>,
}

impl FrameSource {
    /// Wait up to `timeout` for a frame newer than the last one taken.
    pub fn next(&self, timeout: Duration) -> Result<Option<Frame>> {
        let (lock, cv) = &*self.inner;
        let mut slot = lock.lock().unwrap();
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(e) = slot.error.take() {
                return Err(anyhow!("capture: {e}"));
            }
            if let Some(f) = slot.frame.take() {
                return Ok(Some(f));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            slot = cv.wait_timeout(slot, left).unwrap().0;
        }
    }

    /// Tell the capture thread to stop (the consumer is done).
    pub fn close(&self) {
        self.inner.0.lock().unwrap().closed = true;
    }

    fn is_closed(&self) -> bool {
        self.inner.0.lock().unwrap().closed
    }

    fn publish(&self, f: Frame) {
        let (lock, cv) = &*self.inner;
        lock.lock().unwrap().frame = Some(f);
        cv.notify_one();
    }

    fn fail(&self, e: String) {
        let (lock, cv) = &*self.inner;
        lock.lock().unwrap().error = Some(e);
        cv.notify_one();
    }
}

struct Negotiated {
    format: Option<PixelFormat>,
    width: u32,
    height: u32,
    /// Cursor arrives as metadata: keep the last clean frame and draw on copies.
    cursor_meta: bool,
    base: Option<Frame>,
    cursor: Cursor,
    stats: BufferStats,
}

/// Diagnostics: what the compositor sends, logged every few seconds.
#[derive(Default)]
struct BufferStats {
    since: Option<Instant>,
    buffers: u32,
    with_picture: u32,
    with_cursor: u32,
    cursor_ids: u32,
}

/// Pointer state from SPA cursor metadata; the image is premultiplied RGBA.
#[derive(Default)]
struct Cursor {
    visible: bool,
    x: i32,
    y: i32,
    hot_x: i32,
    hot_y: i32,
    width: usize,
    height: usize,
    rgba: Vec<u8>,
}

impl Cursor {
    /// Update from a buffer's cursor metadata; returns whether anything changed.
    fn update(&mut self, m: &spa::buffer::meta::MetaCursor) -> bool {
        if m.id() == 0 {
            return std::mem::replace(&mut self.visible, false);
        }
        let mut changed = !self.visible;
        self.visible = true;
        let p = m.position();
        if (p.x, p.y) != (self.x, self.y) {
            (self.x, self.y) = (p.x, p.y);
            changed = true;
        }
        if let Some(b) = m.bitmap() {
            let h = m.hotspot();
            (self.hot_x, self.hot_y) = (h.x, h.y);
            let (w, ht, stride) = (b.size().width as usize, b.size().height as usize, b.stride().unsigned_abs() as usize);
            // Byte positions of R, G, B, A in the bitmap's pixel format.
            let order = match b.format() {
                VideoFormat::RGBA => Some([0, 1, 2, 3]),
                VideoFormat::BGRA => Some([2, 1, 0, 3]),
                VideoFormat::ARGB => Some([1, 2, 3, 0]),
                VideoFormat::ABGR => Some([3, 2, 1, 0]),
                _ => None,
            };
            match (b.bitmap_data(), order) {
                (Some(data), Some(o)) if w > 0 && ht > 0 && stride >= w * 4 && data.len() >= stride * ht => {
                    self.rgba.clear();
                    for row in data.chunks(stride).take(ht) {
                        for px in row[..w * 4].chunks_exact(4) {
                            self.rgba.extend_from_slice(&[px[o[0]], px[o[1]], px[o[2]], px[o[3]]]);
                        }
                    }
                    (self.width, self.height) = (w, ht);
                }
                // A bitmap without data means an invisible pointer.
                _ => (self.width, self.height) = (0, 0),
            }
            changed = true;
        }
        changed
    }

    /// Alpha-blend the pointer onto `f`.
    fn draw(&self, f: &mut Frame) {
        if !self.visible || self.width == 0 {
            return;
        }
        let (ri, gi, bi) = match f.format {
            PixelFormat::Bgrx | PixelFormat::Bgra => (2, 1, 0),
            PixelFormat::Rgbx | PixelFormat::Rgba => (0, 1, 2),
        };
        let (x0, y0) = (self.x - self.hot_x, self.y - self.hot_y);
        for cy in 0..self.height {
            let fy = y0 + cy as i32;
            if fy < 0 || fy >= f.height as i32 {
                continue;
            }
            for cx in 0..self.width {
                let fx = x0 + cx as i32;
                if fx < 0 || fx >= f.width as i32 {
                    continue;
                }
                let s = &self.rgba[(cy * self.width + cx) * 4..][..4];
                let a = s[3] as u32;
                if a == 0 {
                    continue;
                }
                let p = fy as usize * f.stride + fx as usize * 4;
                let Some(dst) = f.data.get_mut(p..p + 4) else { continue };
                for (src, i) in [(s[0], ri), (s[1], gi), (s[2], bi)] {
                    dst[i] = (src as u32 + dst[i] as u32 * (255 - a) / 255).min(255) as u8;
                }
            }
        }
    }
}

/// Cursor metadata size for a `w`×`h` ARGB pointer image.
fn cursor_meta_size(w: usize, h: usize) -> i32 {
    (std::mem::size_of::<spa::sys::spa_meta_cursor>() + std::mem::size_of::<spa::sys::spa_meta_bitmap>() + w * h * 4) as i32
}

fn serialize(obj: spa::pod::Object) -> Result<Vec<u8>> {
    Ok(spa::pod::serialize::PodSerializer::serialize(std::io::Cursor::new(Vec::new()), &spa::pod::Value::Object(obj))
        .map_err(|e| anyhow!("serializing pod: {e:?}"))?
        .0
        .into_inner())
}

/// Ask for cursor metadata in every buffer (plus the buffer types we can map).
fn cursor_params() -> Result<Vec<Vec<u8>>> {
    let meta = spa::pod::object!(
        spa::utils::SpaTypes::ObjectParamMeta,
        spa::param::ParamType::Meta,
        spa::pod::Property::new(spa::sys::SPA_PARAM_META_type, spa::pod::Value::Id(spa::utils::Id(spa::sys::SPA_META_Cursor))),
        spa::pod::Property::new(
            spa::sys::SPA_PARAM_META_size,
            spa::pod::Value::Choice(spa::pod::ChoiceValue::Int(spa::utils::Choice(
                spa::utils::ChoiceFlags::empty(),
                spa::utils::ChoiceEnum::Range {
                    default: cursor_meta_size(64, 64),
                    min: cursor_meta_size(1, 1),
                    max: cursor_meta_size(384, 384),
                },
            ))),
        ),
    );
    let buffers = spa::pod::object!(
        spa::utils::SpaTypes::ObjectParamBuffers,
        spa::param::ParamType::Buffers,
        spa::pod::Property::new(
            spa::sys::SPA_PARAM_BUFFERS_dataType,
            spa::pod::Value::Int(((1 << spa::sys::SPA_DATA_MemPtr) | (1 << spa::sys::SPA_DATA_MemFd)) as i32),
        ),
    );
    Ok(vec![serialize(buffers)?, serialize(meta)?])
}

/// A dequeued PipeWire buffer, queued back on drop.
struct RawBuffer<'a> {
    stream: &'a pw::stream::Stream,
    raw: *mut pw::sys::pw_buffer,
}

impl<'a> RawBuffer<'a> {
    unsafe fn dequeue(stream: &'a pw::stream::Stream) -> Option<Self> {
        let raw = unsafe { stream.dequeue_raw_buffer() };
        (!raw.is_null()).then_some(Self { stream, raw })
    }

    fn spa(&self) -> Option<&spa::sys::spa_buffer> {
        unsafe { (*self.raw).buffer.as_ref() }
    }

    fn metas(&self) -> &[spa::sys::spa_meta] {
        match self.spa() {
            Some(b) if b.n_metas > 0 && !b.metas.is_null() => unsafe { std::slice::from_raw_parts(b.metas, b.n_metas as usize) },
            _ => &[],
        }
    }

    fn cursor(&self) -> Option<&spa::buffer::meta::MetaCursor> {
        let m = self.metas().iter().find(|m| m.type_ == spa::sys::SPA_META_Cursor)?;
        if m.data.is_null() || (m.size as usize) < std::mem::size_of::<spa::sys::spa_meta_cursor>() {
            return None;
        }
        // MetaCursor is a transparent wrapper around spa_meta_cursor.
        Some(unsafe { &*(m.data as *const spa::buffer::meta::MetaCursor) })
    }

    /// The first data plane's valid bytes and stride, if it holds a picture.
    fn picture(&self) -> Option<(&[u8], usize)> {
        let b = self.spa()?;
        if b.n_datas == 0 || b.datas.is_null() {
            return None;
        }
        let d = unsafe { &*b.datas };
        let chunk = unsafe { d.chunk.as_ref()? };
        if d.data.is_null() || chunk.size == 0 || chunk.stride <= 0 {
            return None;
        }
        let all = unsafe { std::slice::from_raw_parts(d.data as *const u8, d.maxsize as usize) };
        let bytes = all.get(chunk.offset as usize..chunk.offset as usize + chunk.size as usize)?;
        Some((bytes, chunk.stride as usize))
    }
}

impl Drop for RawBuffer<'_> {
    fn drop(&mut self) {
        unsafe { self.stream.queue_raw_buffer(self.raw) };
    }
}

fn handle_buffer(buf: &RawBuffer, n: &mut Negotiated, out: &FrameSource) {
    let Some(format) = n.format else { return };
    let meta = if n.cursor_meta { buf.cursor() } else { None };
    let picture = buf.picture();

    n.stats.buffers += 1;
    n.stats.with_picture += picture.is_some() as u32;
    n.stats.with_cursor += meta.is_some() as u32;
    n.stats.cursor_ids += meta.is_some_and(|m| m.id() != 0) as u32;
    let since = *n.stats.since.get_or_insert_with(Instant::now);
    if since.elapsed() >= Duration::from_secs(5) {
        let s = std::mem::take(&mut n.stats);
        let types: Vec<u32> = buf.metas().iter().map(|m| m.type_).collect();
        tracing::trace!(
            "capture: {} buffers, {} with picture, {} with cursor meta ({} valid), meta types {types:?}; pointer {}x{} at {},{} visible={}",
            s.buffers, s.with_picture, s.with_cursor, s.cursor_ids,
            n.cursor.width, n.cursor.height, n.cursor.x, n.cursor.y, n.cursor.visible
        );
    }

    let cursor_changed = meta.is_some_and(|m| n.cursor.update(m));
    if !n.cursor_meta {
        let Some((pixels, stride)) = picture else { return };
        out.publish(Frame { data: pixels.to_vec(), width: n.width, height: n.height, stride, format, captured: Instant::now() });
        return;
    }
    if let Some((pixels, stride)) = picture {
        let base = n.base.get_or_insert_with(|| Frame {
            data: Vec::new(),
            width: n.width,
            height: n.height,
            stride,
            format,
            captured: Instant::now(),
        });
        base.data.clear();
        base.data.extend_from_slice(pixels);
        (base.width, base.height, base.stride, base.format) = (n.width, n.height, stride, format);
    } else if !cursor_changed {
        return;
    }
    let Some(base) = &n.base else { return };
    let mut frame = base.clone();
    frame.captured = Instant::now();
    n.cursor.draw(&mut frame);
    out.publish(frame);
}

/// Start capturing PipeWire node `node_id` over the portal's remote `fd`.
/// `preferred` is the size we ask for; a virtual monitor takes it as its resolution.
/// With `cursor_meta` the pointer comes as metadata and is drawn here.
pub fn start(fd: OwnedFd, node_id: u32, max_fps: u32, preferred: (u32, u32), cursor_meta: bool) -> Result<FrameSource> {
    let src = FrameSource { inner: Arc::new((Mutex::new(Slot::default()), Condvar::new())) };
    let out = src.clone();
    std::thread::Builder::new().name("pw-video".into()).spawn(move || {
        if let Err(e) = run(fd, node_id, max_fps, preferred, cursor_meta, out.clone()) {
            out.fail(e.to_string());
        }
    })?;
    Ok(src)
}

fn run(fd: OwnedFd, node_id: u32, max_fps: u32, preferred: (u32, u32), cursor_meta: bool, out: FrameSource) -> Result<()> {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None)?;
    // Leave the loop once the consumer closed the source.
    let watch = (mainloop.clone(), out.clone());
    let timer = mainloop.loop_().add_timer(move |_| {
        if watch.1.is_closed() {
            watch.0.quit();
        }
    });
    timer.update_timer(Some(Duration::from_millis(200)), Some(Duration::from_millis(200))).into_result()?;
    let context = pw::context::ContextBox::new(mainloop.loop_(), None)?;
    let core = context.connect_fd(fd, None)?;
    let stream = pw::stream::StreamBox::new(
        &core,
        "wairplay-video",
        pw::properties::properties! {
            *pw::keys::MEDIA_TYPE => "Video",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Screen",
        },
    )?;

    let _listener = stream
        .add_local_listener_with_user_data(Negotiated {
            format: None,
            width: 0,
            height: 0,
            cursor_meta,
            base: None,
            cursor: Cursor::default(),
            stats: BufferStats::default(),
        })
        .state_changed({
            let out = out.clone();
            move |_, _, old, new| {
                tracing::debug!("pipewire video: {old:?} -> {new:?}");
                match new {
                    pw::stream::StreamState::Error(e) => out.fail(format!("screen capture stopped ({e})")),
                    pw::stream::StreamState::Unconnected => out.fail("screen capture stopped".into()),
                    _ => {}
                }
            }
        })
        .param_changed(|stream, n, id, param| {
            let Some(param) = param else { return };
            if id != spa::param::ParamType::Format.as_raw() {
                return;
            }
            let mut info = spa::param::video::VideoInfoRaw::default();
            if info.parse(param).is_err() {
                return;
            }
            n.format = match info.format() {
                VideoFormat::BGRx => Some(PixelFormat::Bgrx),
                VideoFormat::BGRA => Some(PixelFormat::Bgra),
                VideoFormat::RGBx => Some(PixelFormat::Rgbx),
                VideoFormat::RGBA => Some(PixelFormat::Rgba),
                _ => None,
            };
            n.width = info.size().width;
            n.height = info.size().height;
            n.base = None;
            if n.cursor_meta {
                match cursor_params() {
                    Ok(bytes) => {
                        let mut pods: Vec<&spa::pod::Pod> = bytes.iter().filter_map(|b| spa::pod::Pod::from_bytes(b)).collect();
                        match stream.update_params(&mut pods) {
                            Ok(()) => tracing::debug!("requested cursor metadata"),
                            Err(e) => tracing::warn!("requesting cursor metadata: {e}"),
                        }
                    }
                    Err(e) => tracing::warn!("{e:#}"),
                }
            }
            tracing::info!(
                "capture format {:?} {}x{} @ {}/{}",
                info.format(),
                n.width,
                n.height,
                info.framerate().num,
                info.framerate().denom
            );
        })
        .process({
            let out = out.clone();
            move |stream, n| {
                // SAFETY: the raw buffer is handed back by `RawBuffer`'s Drop.
                let Some(buf) = (unsafe { RawBuffer::dequeue(stream) }) else { return };
                handle_buffer(&buf, n, &out);
            }
        })
        .register()?;

    let obj = spa::pod::object!(
        spa::utils::SpaTypes::ObjectParamFormat,
        spa::param::ParamType::EnumFormat,
        spa::pod::property!(spa::param::format::FormatProperties::MediaType, Id, spa::param::format::MediaType::Video),
        spa::pod::property!(spa::param::format::FormatProperties::MediaSubtype, Id, spa::param::format::MediaSubtype::Raw),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoFormat,
            Choice,
            Enum,
            Id,
            VideoFormat::BGRx,
            VideoFormat::BGRx,
            VideoFormat::BGRA,
            VideoFormat::RGBx,
            VideoFormat::RGBA
        ),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoSize,
            Choice,
            Range,
            Rectangle,
            spa::utils::Rectangle { width: preferred.0, height: preferred.1 },
            spa::utils::Rectangle { width: 1, height: 1 },
            spa::utils::Rectangle { width: 8192, height: 8192 }
        ),
        spa::pod::property!(
            spa::param::format::FormatProperties::VideoFramerate,
            Choice,
            Range,
            Fraction,
            spa::utils::Fraction { num: max_fps, denom: 1 },
            spa::utils::Fraction { num: 0, denom: 1 },
            spa::utils::Fraction { num: max_fps, denom: 1 }
        ),
    );
    let values: Vec<u8> = spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(obj),
    )
    .map_err(|e| anyhow!("serializing format pod: {e:?}"))?
    .0
    .into_inner();
    let extra = if cursor_meta { cursor_params()? } else { Vec::new() };
    let mut params = vec![spa::pod::Pod::from_bytes(&values).ok_or_else(|| anyhow!("bad format pod"))?];
    params.extend(extra.iter().filter_map(|b| spa::pod::Pod::from_bytes(b)));
    stream.connect(
        spa::utils::Direction::Input,
        Some(node_id),
        pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
        &mut params,
    )?;
    mainloop.run();
    Ok(())
}
