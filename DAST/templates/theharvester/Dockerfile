# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dastkit local theHarvester image (multi-arch, native arm64/amd64)
#
# Source policy: installed from the official upstream repository maintained by
# Christian Martorella - https://github.com/laramies/theHarvester
# Tracks upstream master (theHarvester 5.x), which requires Python >= 3.14.
FROM python:3.14-slim

ENV DEBIAN_FRONTEND=noninteractive

ARG THEHARVESTER_REF=master

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --quiet --depth 1 --branch "$THEHARVESTER_REF" \
        https://github.com/laramies/theHarvester /opt/theHarvester \
    && pip install --no-cache-dir /opt/theHarvester \
    && rm -rf /opt/theHarvester
