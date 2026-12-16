# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

wairplay is an AirPlay *sender* in Rust: it mirrors a Linux Wayland desktop (with audio) to an Apple TV, or uses the TV as a second display. Tray app by default; CLI subcommands for everything else. GPL-3.0-or-later.

## Commands

```sh
cargo build --release                 # needs libpipewire-0.3-dev, libva-dev, libdrm-dev, libavcodec-dev, libswscale-dev, libclang-dev
cargo test                            # unit tests (protocol/crypto; no network or desktop needed)
cargo test fairplay                   # tests whose name contains "fairplay"
RUST_LOG=wairplay=debug ./target/release/wairplay              # tray mode
./target/release/wairplay list                                 # receivers on the network
./target/release/wairplay mirror "Living Room" [--extend]      # mirror / second display until Ctrl-C
./target/release/wairplay capture-test --out x.h264            # capture+encode only, no receiver
./target/release/wairplay test-pattern <device> file.h264      # stream an Annex-B file (needs AUD NALs)
packaging/build-appimage.sh           # local AppImage build in the same container as CI
```

Real testing needs an AirPlay receiver (an Apple TV, paired once with `wairplay pair`; keys are stored in `~/.config/wairplay/`). Mirroring opens the GNOME screen-share dialog the first time per source type (restore tokens are saved afterwards), so the user must be present to approve it and to watch the TV.

## Architecture

Data flow for a session (`control::mirror`, shared by CLI and tray):

```
portal (capture/portal.rs) → PipeWire fd + node → capture/video.rs thread (latest-frame slot)
  → pipeline.rs encode thread (encode.rs: FFmpeg FFI, VA-API h264 or libx264) → AccessUnit (h264.rs)
  → mirror/video.rs: 128-byte header + encrypted AVCC over TCP to the receiver's dataPort
capture/audio.rs (default sink monitor, S16LE 44.1k) → mirror/audio.rs: RTP PCM over UDP + sync packets
```

Control plane: `discovery.rs` (mDNS `_airplay._tcp`) → `rtsp.rs` (RTSP/1.0 + binary plists, HAP-encrypted after pair-verify) → `pairing/` (HomeKit pair-setup with SRP/TLV8, pair-verify) → `session.rs` (session SETUP → RECORD → stream SETUP type 110 video / 96 audio, `/feedback` every 2 s, TEARDOWN). `timing.rs` answers the receiver's NTP timing requests; `events.rs` serves the receiver's event channel. Both are required or stream SETUP hangs/fails.

Security modes (`session.rs` header explains): **HomeKit** when paired (Apple TV) — no FairPlay, ChaCha20-Poly1305 video keyed from the pair-verify secret; **FairPlay** (`fairplay.rs`, ported from UxPlay's LGPL clean-room code) only for receivers that don't pair, e.g. UxPlay.

Tray (`tray.rs`): ksni StatusNotifierItem; a controller loop owns state and receives `Cmd`s from menu callbacks. GNOME closes tray menus after every click, so prefer direct per-receiver actions over tick boxes. Pairing UI (`pair_dialog.rs`, egui) runs as a child process `wairplay pair-dialog …` because a process can only create one GUI event loop.

## Hard-won protocol facts (don't re-investigate)

- Never send an empty type-0 video packet: the Apple TV resets the connection. Codec (type 1) and heartbeat packets are sent unencrypted.
- Don't send `X-Apple-ET` on `/fp-setup`: tvOS then falls back to FairPlay v3 and phase 2 returns 403.
- Media timestamps are the monotonic clock in NTP 32.32 format *without* the 1900 epoch; timing replies include the epoch (`timing.rs`).
- Second-display mode uses the portal's VIRTUAL source. GNOME neither draws the pointer into those frames nor sends frames for pointer-only moves, so the capture uses cursor METADATA mode and draws the cursor itself. That only works if the stream requests both a `Buffers` and a `Meta(Cursor)` param (`capture/video.rs`).
- In a long-running process, everything must shut down per session: capture threads quit when their consumer is dropped/closed, and `ScreenCast::close()` ends the portal share.
- mDNS browsing can miss the Apple TV for several seconds; `discovery::find` waits up to 15 s and stops at the first exact match.

## Packaging

The AppImage is built by `.github/workflows/appimage.yml` in the container from `packaging/Dockerfile` (Ubuntu 22.04 for a low glibc requirement; don't move the base to a newer Ubuntu). FFmpeg and x264 are built static with pinned versions (GPL corresponding source) and linked via the `static-ffmpeg` feature. PipeWire 1.2.8 is built there only for headers/linking. libpipewire, libva, libdrm and glibc must stay dynamic from the host; `packaging/appimage-inside.sh` fails the build if FFmpeg/x264 end up dynamic. Pushing a `v*` tag publishes a GitHub release; tags containing `-` (e.g. `v0.1.0-beta.3`) become pre-releases. Push to `main` and let it pass before tagging.
