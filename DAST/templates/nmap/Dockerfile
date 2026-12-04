# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dastkit local nmap image (multi-arch, native arm64/amd64)
#
# Source policy: nmap is built from the official upstream release tarball
# published by the Nmap Project (Gordon "Fyodor" Lyon) on nmap.org - the
# creator's own distribution channel - not from a distro repackage.
#   upstream: https://nmap.org/  |  https://nmap.org/dist/
# Debian's nmap package lags upstream (stable ships 7.95), which matters here
# because NSE script coverage is version-dependent.
FROM debian:stable-slim AS build

ENV DEBIAN_FRONTEND=noninteractive

ARG NMAP_VERSION=7.991
ARG NMAP_SHA256=a5d507f29437bef3bedd4771ff9aaa8fc1c2a109ddba1f5b1cf12027456929be

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        libssl-dev \
        libpcap-dev \
        zlib1g-dev \
        curl \
        bzip2 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Official tarball from nmap.org, pinned + checksum-verified.
RUN curl -fsSL -o /tmp/nmap.tar.bz2 \
        "https://nmap.org/dist/nmap-${NMAP_VERSION}.tar.bz2" \
    && echo "${NMAP_SHA256}  /tmp/nmap.tar.bz2" | sha256sum -c - \
    && mkdir -p /usr/src/nmap \
    && tar -xjf /tmp/nmap.tar.bz2 -C /usr/src/nmap --strip-components=1 \
    && rm /tmp/nmap.tar.bz2

WORKDIR /usr/src/nmap
# ndiff/zenmap/nping are not used by dastkit - skip them to keep the image lean.
RUN ./configure \
        --prefix=/usr/local \
        --without-ndiff \
        --without-zenmap \
        --without-nping \
    && make -j"$(nproc)" \
    && make install DESTDIR=/opt/stage

# --------------------------------------------------------------- runtime ---
FROM debian:stable-slim

ENV DEBIAN_FRONTEND=noninteractive

# Runtime shared libraries only; dnsutils stays distro-provided (OS utility,
# not a scanning tool).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libssl3 \
        libpcap0.8 \
        zlib1g \
        dnsutils \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /opt/stage/usr/local /usr/local

RUN ldconfig && nmap --version

ENTRYPOINT ["nmap"]
