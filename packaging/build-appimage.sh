#!/usr/bin/env bash
# Build dist/wairplay-x86_64.AppImage locally, using the same container as CI.
set -euo pipefail
cd "$(dirname "$0")/.."
IMAGE=wairplay-appimage-builder

docker build -t "$IMAGE" packaging
mkdir -p dist
docker run --rm \
    -v "$PWD":/src \
    -v wairplay-cargo-registry:/root/.cargo/registry \
    -v wairplay-target:/build/target \
    -e CARGO_TARGET_DIR=/build/target \
    -w /src \
    "$IMAGE" bash -euc "packaging/appimage-inside.sh /src/dist; chown -R $(id -u):$(id -g) /src/dist"
