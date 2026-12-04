# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dastkit local TLS / post-quantum probe image (multi-arch, native arm64/amd64)
#
# Source policy: the TLS stack is OpenSSL from Debian stable, which carries the
# upstream OpenSSL 3.5 LTS line. 3.5 is the first release with ML-KEM and
# ML-DSA built in (no provider or fork needed), which is what lets one plain
# `openssl s_client` offer X25519MLKEM768 and friends and report whether the
# server chose them. The build fails if the openssl it got is older than 3.5,
# rather than shipping a probe that would report "no PQC" for every target.
# tlsprobe.py is bundled with dastkit (this repo) and uses only the stdlib.
FROM debian:stable-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssl \
        python3 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN openssl version \
    && openssl version | grep -Eq 'OpenSSL (3\.([5-9]|[1-9][0-9])|[4-9])\.' \
    && openssl list -kem-algorithms | grep -qi 'X25519MLKEM768'

COPY tlsprobe.py /opt/dastkit/tlsprobe.py

WORKDIR /tmp
ENTRYPOINT ["python3", "/opt/dastkit/tlsprobe.py"]
