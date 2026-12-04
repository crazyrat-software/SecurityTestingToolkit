# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dastkit local testssl.sh image (multi-arch, native arm64/amd64)
#
# Source policy: cloned from the official upstream repository maintained by
# Dirk Wetter and the testssl.sh project - https://github.com/testssl/testssl.sh
# Pinned to an upstream release tag (>= 3.x is required for --format json).
FROM debian:stable-slim

ENV DEBIAN_FRONTEND=noninteractive

ARG TESTSSL_VERSION=v3.2.4

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git \
        curl \
        openssl \
        ca-certificates \
        jq \
        unzip \
        bzip2 \
        bc \
        file \
        bsdextrautils \
        procps \
        dnsutils \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --quiet --depth 1 --branch "$TESTSSL_VERSION" \
        https://github.com/testssl/testssl.sh.git /opt/testssl

# testssl.sh refuses to start unless its whole prerequisite chain is present:
# hexdump (bsdextrautils), ps (procps) and dig/host (dnsutils). This smoke test
# fails the build rather than shipping an image that dies at scan time.
RUN /opt/testssl/testssl.sh --version >/dev/null

WORKDIR /opt/testssl
ENTRYPOINT ["/opt/testssl/testssl.sh"]
