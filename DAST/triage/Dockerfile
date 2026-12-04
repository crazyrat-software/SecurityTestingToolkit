# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Claude (review tool and triage): Claude Code, plus the one script that drives both.
#
# triage.py is baked in rather than bind-mounted, so the only host paths a
# container of this image sees are what dastkit mounts for the role it runs:
# `review` gets the scan's raw tool output (read-only) and findings/; `triage`
# gets report-full.html (read-only) and a scratch directory, and nothing else.
# Neither role is given a way to reach the scan target: the model reads captured
# text, it never sends a packet. Pin the Claude Code release with
# CLAUDE_CODE_VERSION in config/dastkit.conf.
FROM node:24.22.3-trixie-slim

ARG CLAUDE_CODE_VERSION=latest

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 ripgrep ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g --no-fund --no-audit "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && npm cache clean --force \
 && claude --version

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DISABLE_AUTOUPDATER=1 \
    DISABLE_TELEMETRY=1 \
    DISABLE_ERROR_REPORTING=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1

COPY triage.py /opt/triage/triage.py

WORKDIR /data
ENTRYPOINT ["python3", "/opt/triage/triage.py"]
