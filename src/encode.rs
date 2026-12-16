//! H.264 encoding through FFmpeg's C API: VA-API (`h264_vaapi`, low-power,
//! low-delay, no B-frames) with libx264 (zerolatency) as software fallback.
//! Input frames are scaled and converted with swscale.

use std::ffi::{CStr, CString};
use std::ptr;

use anyhow::{Result, anyhow, bail};
use ffmpeg_sys_next as ff;
use ff::{AVPixelFormat, AVPixelFormat::*};

use crate::capture::video::{Frame, PixelFormat};

#[derive(Clone, Debug)]
pub struct Config {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    /// Keyframe interval in frames.
    pub gop: u32,
    /// Try VA-API first.
    pub hardware: bool,
    pub vaapi_device: String,
}

fn err_str(code: i32) -> String {
    let mut buf = [0 as libc::c_char; 128];
    unsafe {
        ff::av_strerror(code, buf.as_mut_ptr(), buf.len());
        CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
    }
}

fn check(code: i32, what: &str) -> Result<i32> {
    if code < 0 { Err(anyhow!("{what}: {}", err_str(code))) } else { Ok(code) }
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("no NUL in string")
}

fn av_format(f: PixelFormat) -> AVPixelFormat {
    match f {
        PixelFormat::Bgrx => AV_PIX_FMT_BGR0,
        PixelFormat::Bgra => AV_PIX_FMT_BGRA,
        PixelFormat::Rgbx => AV_PIX_FMT_RGB0,
        PixelFormat::Rgba => AV_PIX_FMT_RGBA,
    }
}

/// Output size for a capture size, limited to `max_height` (aspect kept, even dimensions).
pub fn fit(width: u32, height: u32, max_height: u32) -> (u32, u32) {
    let (w, h) = if height > max_height {
        ((width as u64 * max_height as u64 / height as u64) as u32, max_height)
    } else {
        (width, height)
    };
    (w & !1, h & !1)
}

pub struct Encoder {
    ctx: *mut ff::AVCodecContext,
    hw_device: *mut ff::AVBufferRef,
    sws: *mut ff::SwsContext,
    sw_frame: *mut ff::AVFrame,
    pkt: *mut ff::AVPacket,
    pts: i64,
    pub name: &'static str,
    pub cfg: Config,
}

// The FFmpeg objects are owned exclusively by this struct.
unsafe impl Send for Encoder {}

impl Encoder {
    pub fn new(cfg: Config) -> Result<Self> {
        if cfg.hardware {
            match Self::open(cfg.clone(), true) {
                Ok(e) => return Ok(e),
                Err(e) => tracing::warn!("VA-API encoder unavailable ({e:#}); using libx264"),
            }
        }
        Self::open(cfg, false)
    }

    fn open(cfg: Config, hw: bool) -> Result<Self> {
        unsafe {
            let name = if hw { "h264_vaapi" } else { "libx264" };
            let codec = ff::avcodec_find_encoder_by_name(cstr(name).as_ptr());
            if codec.is_null() {
                bail!("FFmpeg has no {name} encoder");
            }
            let mut enc = Encoder {
                ctx: ff::avcodec_alloc_context3(codec),
                hw_device: ptr::null_mut(),
                sws: ptr::null_mut(),
                sw_frame: ff::av_frame_alloc(),
                pkt: ff::av_packet_alloc(),
                pts: 0,
                name: if hw { "VA-API" } else { "libx264" },
                cfg: cfg.clone(),
            };
            let c = &mut *enc.ctx;
            c.width = cfg.width as i32;
            c.height = cfg.height as i32;
            c.time_base = ff::AVRational { num: 1, den: 1000 };
            c.framerate = ff::AVRational { num: cfg.fps as i32, den: 1 };
            c.gop_size = cfg.gop as i32;
            c.max_b_frames = 0;
            c.bit_rate = cfg.bitrate_kbps as i64 * 1000;
            c.rc_max_rate = c.bit_rate;
            c.rc_buffer_size = (c.bit_rate / cfg.fps.max(1) as i64 * 2) as i32; // ~2 frames of buffer
            c.colorspace = ff::AVColorSpace::AVCOL_SPC_BT709;
            c.color_primaries = ff::AVColorPrimaries::AVCOL_PRI_BT709;
            c.color_trc = ff::AVColorTransferCharacteristic::AVCOL_TRC_BT709;
            c.color_range = ff::AVColorRange::AVCOL_RANGE_MPEG;

            let mut opts: *mut ff::AVDictionary = ptr::null_mut();
            let mut set = |k: &str, v: &str| {
                ff::av_dict_set(&mut opts, cstr(k).as_ptr(), cstr(v).as_ptr(), 0);
            };
            let sw_format;
            if hw {
                let dev = cstr(&cfg.vaapi_device);
                check(
                    ff::av_hwdevice_ctx_create(&mut enc.hw_device, ff::AVHWDeviceType::AV_HWDEVICE_TYPE_VAAPI, dev.as_ptr(), ptr::null_mut(), 0),
                    "opening VA-API device",
                )?;
                let frames = ff::av_hwframe_ctx_alloc(enc.hw_device);
                let fc = &mut *((*frames).data as *mut ff::AVHWFramesContext);
                fc.format = AV_PIX_FMT_VAAPI;
                fc.sw_format = AV_PIX_FMT_NV12;
                fc.width = c.width;
                fc.height = c.height;
                fc.initial_pool_size = 4;
                let mut frames = frames;
                if let Err(e) = check(ff::av_hwframe_ctx_init(frames), "creating VA-API frame pool") {
                    ff::av_buffer_unref(&mut frames);
                    return Err(e);
                }
                c.hw_frames_ctx = frames;
                c.pix_fmt = AV_PIX_FMT_VAAPI;
                sw_format = AV_PIX_FMT_NV12;
                set("low_power", "1");
                set("async_depth", "1");
                set("rc_mode", "VBR");
                set("profile", "high");
                set("sei", "0");
                set("aud", "0");
            } else {
                c.pix_fmt = AV_PIX_FMT_YUV420P;
                sw_format = AV_PIX_FMT_YUV420P;
                c.thread_count = 0;
                set("preset", "veryfast");
                set("tune", "zerolatency");
                set("profile", "high");
                set("x264-params", "aud=0:repeat-headers=1");
            }
            let r = ff::avcodec_open2(enc.ctx, codec, &mut opts);
            ff::av_dict_free(&mut opts);
            check(r, &format!("opening {name}"))?;

            let f = &mut *enc.sw_frame;
            f.format = sw_format as i32;
            f.width = c.width;
            f.height = c.height;
            check(ff::av_frame_get_buffer(enc.sw_frame, 0), "allocating frame")?;
            tracing::info!("encoder: {} {}x{} @ {} fps, {} kbit/s", enc.name, cfg.width, cfg.height, cfg.fps, cfg.bitrate_kbps);
            Ok(enc)
        }
    }

    /// Encode one captured frame; returns finished Annex-B access units.
    pub fn encode(&mut self, frame: &Frame, force_keyframe: bool) -> Result<Vec<Vec<u8>>> {
        unsafe {
            let c = &*self.ctx;
            let in_fmt = av_format(frame.format);
            let out_fmt: AVPixelFormat = std::mem::transmute((*self.sw_frame).format);
            self.sws = ff::sws_getCachedContext(
                self.sws,
                frame.width as i32,
                frame.height as i32,
                in_fmt,
                c.width,
                c.height,
                out_fmt,
                ff::SwsFlags::SWS_BILINEAR as i32,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
            );
            if self.sws.is_null() {
                bail!("swscale: unsupported conversion");
            }
            let bt709 = ff::sws_getCoefficients(ff::SWS_CS_ITU709);
            ff::sws_setColorspaceDetails(self.sws, bt709, 1, bt709, 0, 0, 1 << 16, 1 << 16);

            check(ff::av_frame_make_writable(self.sw_frame), "frame not writable")?;
            let src = [frame.data.as_ptr()];
            let stride = [frame.stride as i32];
            let dst = &*self.sw_frame;
            ff::sws_scale(
                self.sws,
                src.as_ptr(),
                stride.as_ptr(),
                0,
                frame.height as i32,
                dst.data.as_ptr() as *const *mut u8,
                dst.linesize.as_ptr(),
            );

            let input = if self.hw_device.is_null() {
                let f = ff::av_frame_alloc();
                check(ff::av_frame_ref(f, self.sw_frame), "frame ref")?;
                f
            } else {
                let f = ff::av_frame_alloc();
                check(ff::av_hwframe_get_buffer(c.hw_frames_ctx, f, 0), "getting VA-API surface")?;
                check(ff::av_hwframe_transfer_data(f, self.sw_frame, 0), "uploading frame to GPU")?;
                f
            };
            (*input).pts = self.pts;
            self.pts += 1000 / self.cfg.fps.max(1) as i64;
            if force_keyframe {
                (*input).pict_type = ff::AVPictureType::AV_PICTURE_TYPE_I;
                (*input).flags |= ff::AV_FRAME_FLAG_KEY;
            }
            let r = ff::avcodec_send_frame(self.ctx, input);
            let mut input = input;
            ff::av_frame_free(&mut input);
            check(r, "sending frame to encoder")?;

            let mut out = Vec::new();
            loop {
                let r = ff::avcodec_receive_packet(self.ctx, self.pkt);
                if r == ff::AVERROR(ff::EAGAIN) || r == ff::AVERROR_EOF {
                    break;
                }
                check(r, "receiving packet")?;
                let p = &*self.pkt;
                out.push(std::slice::from_raw_parts(p.data, p.size as usize).to_vec());
                ff::av_packet_unref(self.pkt);
            }
            Ok(out)
        }
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        unsafe {
            ff::avcodec_free_context(&mut self.ctx);
            ff::av_frame_free(&mut self.sw_frame);
            ff::av_packet_free(&mut self.pkt);
            if !self.sws.is_null() {
                ff::sws_freeContext(self.sws);
            }
            if !self.hw_device.is_null() {
                ff::av_buffer_unref(&mut self.hw_device);
            }
        }
    }
}
