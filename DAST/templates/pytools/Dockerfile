# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dastkit local python tools image (multi-arch, native arm64/amd64)
#
# Source policy: every tool comes from its creator's own official channel.
# - dnsrecon   : github.com/darkoperator/dnsrecon (Carlos Perez, the author)
#                installed from git, NOT from the PyPI "dnsrecon" package -
#                that package is published from cr0hn/dnsrecon, a third-party
#                fork last updated in 2021. Upstream is actively maintained.
# - checkdmarc : PyPI package published by the DomainAware project itself
#                (project_urls -> github.com/domainaware/checkdmarc)
# - dnstwist   : PyPI package published by Marcin Ulikowski, the author
#                (project_urls -> github.com/elceef/dnstwist)
# - mailenum.py : bundled with dastkit (this repo)
#
# Upstream dnsrecon master now uses `except A, B:` (PEP 758), which only Python
# 3.14 accepts, so this image is on 3.14; 3.13 fails to build it.
FROM python:3.14-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git \
        dnsutils \
        whois \
        libpcap0.8 \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# dnsrecon from the author's official repository.
ARG DNSRECON_REF=master
RUN pip install --no-cache-dir \
        "git+https://github.com/darkoperator/dnsrecon.git@${DNSRECON_REF}"

# checkdmarc and dnstwist from their authors' official PyPI releases.
RUN pip install --no-cache-dir checkdmarc dnstwist

# dnsrecon's packaged brute-force list, at a path that survives a change of
# Python version or of the package's own layout (it moved from wordlist/ to
# data/). The build fails if the list is not found, rather than shipping an image
# whose DNSRECON_WORDLIST=builtin silently breaks.
RUN mkdir -p /opt/dastkit \
    && ln -s "$(python3 -c 'import dnsrecon,os; print(os.path.join(os.path.dirname(dnsrecon.__file__), "data", "subdomains-top1mil.txt"))')" \
        /opt/dastkit/subdomains-top1mil.txt \
    && test -s /opt/dastkit/subdomains-top1mil.txt

COPY mailenum.py /opt/dastkit/mailenum.py
