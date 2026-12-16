# wairplay

Mirror your Linux (Wayland) desktop, with sound, to an Apple TV over AirPlay —
or use the TV as a second display that extends your desktop.

wairplay is an AirPlay *sender*: it uses real screen mirroring (H.264 over the
AirPlay mirroring protocol, low latency), not "play a video URL". It runs as a
tray icon; a command-line interface is available too.

## Features

- Screen capture through the xdg-desktop-portal (GNOME, KDE and other
  Wayland desktops); the share dialog is shown once and remembered.
- Hardware H.264 encoding with VA-API (Intel/AMD), with a libx264 software fallback.
- Second-display mode: the TV becomes an extra monitor (a virtual monitor
  created through the portal) that you can drag windows onto.
- Desktop audio (whatever plays on your default output) in sync with the picture.
- HomeKit pairing with the Apple TV (a PIN appears on the TV once).
- Works with receivers that don't require pairing (e.g. UxPlay) via FairPlay.

## Install

Download `wairplay-x86_64.AppImage` from the
[releases](https://github.com/smitb/wairplay/releases), make it executable and run it:

```sh
chmod +x wairplay-x86_64.AppImage
./wairplay-x86_64.AppImage
```

Requirements on the system: PipeWire, xdg-desktop-portal, and for hardware
encoding a VA-API driver (`intel-media-va-driver` or Mesa). On GNOME the tray
icon needs the *AppIndicator and KStatusNotifierItem Support* extension, which
Ubuntu enables by default.

## Use

Click the tray icon, open your Apple TV's submenu and choose *Mirror screen*
or *Use as second display*. The first time, wairplay asks the TV for a PIN and
opens a small window to type it in. *Stop sharing* ends the session; picking
the other mode switches directly. In second-display mode the TV appears in
Settings → Displays, where you can arrange it next to your screen.

Command line (the same binary, or the AppImage with arguments):

```sh
wairplay list                     # receivers on the network
wairplay pair "Living Room"       # pair; type the PIN shown on the TV
wairplay mirror "Living Room"     # mirror until Ctrl-C
wairplay mirror --extend "Living Room"   # use the TV as a second display
wairplay mirror --help            # fps, bitrate, resolution, audio options
```

Pairing keys are stored in `~/.config/wairplay/`.

## Building

```sh
sudo apt install libpipewire-0.3-dev libva-dev libdrm-dev libavcodec-dev \
    libswscale-dev libclang-dev pkg-config
cargo build --release
```

The AppImage is built in an Ubuntu 22.04 container with a minimal static
FFmpeg and x264 (`packaging/`): run `packaging/build-appimage.sh` locally, or
push a `v*` tag and the GitHub workflow publishes a release.

## License

GPL-3.0-or-later; see [LICENSE](LICENSE). The FairPlay handshake is ported from
UxPlay's clean-room implementation (LGPL-2.1-or-later). AppImage builds contain
FFmpeg and x264 (GPL); their exact versions are pinned in `packaging/Dockerfile`.

wairplay is not affiliated with Apple. AirPlay and Apple TV are trademarks of Apple Inc.
