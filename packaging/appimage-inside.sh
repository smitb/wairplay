#!/usr/bin/env bash
# Runs inside the packaging container (see packaging/Dockerfile): builds
# wairplay against the static FFmpeg in /opt/deps and packs the AppImage.
# Usage: appimage-inside.sh <output-dir>
set -euo pipefail
OUT=${1:?output directory}
cd "$(dirname "$0")/.."

cargo build --release --locked --features static-ffmpeg
BIN=${CARGO_TARGET_DIR:-target}/release/wairplay

echo "--- dynamic dependencies (must all be host system libraries):"
ldd "$BIN" | sed 's/^/    /'
if ldd "$BIN" | grep -Eq 'libav|libsw|x264'; then
    echo "error: FFmpeg/x264 linked dynamically" >&2
    exit 1
fi

APPDIR=$(mktemp -d)/AppDir
install -Dm755 "$BIN" "$APPDIR/usr/bin/wairplay"
install -Dm644 packaging/wairplay.desktop "$APPDIR/wairplay.desktop"
install -Dm644 packaging/wairplay.svg "$APPDIR/wairplay.svg"
install -Dm644 LICENSE "$APPDIR/usr/share/licenses/wairplay/LICENSE"
cat > "$APPDIR/AppRun" <<'RUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/wairplay" "$@"
RUN
chmod +x "$APPDIR/AppRun"

mkdir -p "$OUT"
ARCH=x86_64 appimagetool --no-appstream "$APPDIR" "$OUT/wairplay-x86_64.AppImage"
"$OUT/wairplay-x86_64.AppImage" --help >/dev/null
echo "Built $OUT/wairplay-x86_64.AppImage"
