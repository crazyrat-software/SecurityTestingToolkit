# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dastkit local web/email active-testing image (multi-arch, native arm64/amd64)
# Bundles several small, single-purpose open-source scanners that share a
# debian base. No ENTRYPOINT: dastkit invokes each tool by full command.
#
# Source policy: every scanner is installed from its creator's own official
# repository/release, never from a distro repackage. Only language runtimes
# and generic OS libraries come from Debian.
# - nikto    : github.com/sullo/nikto            (Chris Sullo)      web scope
# - whatweb  : github.com/urbanadventurer/WhatWeb (Andrew Horton)   web scope
# - wafw00f  : github.com/EnableSecurity/wafw00f  (Enable Security) web scope
# - swaks    : github.com/jetmore/swaks           (John Jetmore)    email scope
FROM debian:stable-slim

ENV DEBIAN_FRONTEND=noninteractive

ARG NIKTO_VERSION=2.6.1
ARG WHATWEB_VERSION=v0.6.4
ARG WAFW00F_VERSION=v2.4.2
ARG SWAKS_VERSION=v20240103.0

# Language runtimes + libraries only (perl for nikto/swaks, ruby for whatweb,
# python for wafw00f). The scanners themselves are installed from upstream.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git \
        curl \
        perl \
        libnet-ssleay-perl \
        libio-socket-ssl-perl \
        libwhisker2-perl \
        libxml-writer-perl \
        libjson-perl \
        ruby \
        ruby-dev \
        build-essential \
        python3 \
        python3-venv \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ---- nikto: official upstream repo, pinned to a release tag (pure perl) ----
RUN git clone --quiet --depth 1 --branch "$NIKTO_VERSION" \
        https://github.com/sullo/nikto.git /opt/nikto \
    && chmod +x /opt/nikto/program/nikto.pl \
    && ln -s /opt/nikto/program/nikto.pl /usr/local/bin/nikto

# ---- whatweb: official upstream repo, pinned to a release tag (ruby) ----
# Runtime gems come from rubygems.org, ruby's official package channel.
RUN git clone --quiet --depth 1 --branch "$WHATWEB_VERSION" \
        https://github.com/urbanadventurer/WhatWeb.git /opt/whatweb \
    && gem install --no-document ipaddr addressable json \
    && ln -s /opt/whatweb/whatweb /usr/local/bin/whatweb

# ---- wafw00f: official upstream repo, pinned to a release tag (python) ----
# Installed into its own venv so it never touches the system python.
RUN python3 -m venv /opt/wafw00f-venv \
    && /opt/wafw00f-venv/bin/pip install --no-cache-dir \
        "git+https://github.com/EnableSecurity/wafw00f.git@${WAFW00F_VERSION}" \
    && ln -s /opt/wafw00f-venv/bin/wafw00f /usr/local/bin/wafw00f

# ---- swaks: official upstream release tarball (single perl script) ----
# Use the published release artifact, not the raw repo file: only the packaged
# release has the version string substituted (the in-repo copy says DEVRELEASE).
RUN mkdir -p /opt/swaks \
    && curl -fsSL -o /tmp/swaks.tar.gz \
        "https://github.com/jetmore/swaks/releases/download/${SWAKS_VERSION}/swaks-${SWAKS_VERSION#v}.tar.gz" \
    && tar -xzf /tmp/swaks.tar.gz -C /opt/swaks --strip-components=1 \
    && rm /tmp/swaks.tar.gz \
    && chmod +x /opt/swaks/swaks \
    && ln -s /opt/swaks/swaks /usr/local/bin/swaks

# Build toolchain was only needed for native gem extensions.
RUN apt-get purge -y build-essential ruby-dev \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp
