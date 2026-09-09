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
# Upstream dnsrecon requires Python >= 3.12 (the old "<= 3.13 / FancyURLopener"
# constraint came from the stale PyPI fork and no longer applies).
FROM python:3.13-slim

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

COPY mailenum.py /opt/dastkit/mailenum.py
