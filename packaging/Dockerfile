# Build environment for the wairplay AppImage. Ubuntu 22.04 keeps the glibc
# requirement low (2.35). FFmpeg and x264 are built as minimal static libraries;
# libpipewire, libva and the VA driver come from the user's system at runtime.
FROM ubuntu:22.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential ca-certificates curl git nasm pkg-config clang libclang-dev \
        libva-dev libdrm-dev libpipewire-0.3-dev libspa-0.2-dev file \
    && rm -rf /var/lib/apt/lists/*
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
ENV PATH=/root/.cargo/bin:$PATH

# Pinned so each release maps to exact sources (GPL corresponding source).
ARG X264_COMMIT=b35605ace3ddf7c1a5d67a2eb553f034aef41d55
RUN mkdir -p /deps-src/x264 && cd /deps-src/x264 \
    && git init -q && git fetch -q --depth 1 https://code.videolan.org/videolan/x264.git ${X264_COMMIT} \
    && git checkout -q FETCH_HEAD \
    && ./configure --prefix=/opt/deps --enable-static --enable-pic --disable-cli \
    && make -j"$(nproc)" && make install

ARG FFMPEG_REF=n8.1.4
RUN git clone --depth 1 --branch ${FFMPEG_REF} https://git.ffmpeg.org/ffmpeg.git /deps-src/ffmpeg \
    && cd /deps-src/ffmpeg \
    && PKG_CONFIG_PATH=/opt/deps/lib/pkgconfig ./configure --prefix=/opt/deps \
        --enable-gpl --enable-static --disable-shared --enable-pic \
        --disable-programs --disable-doc --disable-network --disable-autodetect \
        --disable-everything --disable-avformat --disable-avfilter --disable-avdevice --disable-swresample \
        --enable-avcodec --enable-avutil --enable-swscale \
        --enable-vaapi --enable-libdrm --enable-libx264 \
        --enable-encoder=h264_vaapi,libx264 \
    && make -j"$(nproc)" && make install

RUN curl -sSfL -o /usr/local/bin/appimagetool \
        https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-x86_64.AppImage \
    && chmod +x /usr/local/bin/appimagetool
ENV APPIMAGE_EXTRACT_AND_RUN=1
ENV PKG_CONFIG_PATH=/opt/deps/lib/pkgconfig
