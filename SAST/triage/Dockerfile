# Claude triage: Claude Code, plus the one script that drives it.
#
# triage.py is baked in rather than bind-mounted, so the only host paths this
# container sees are the repository (read-only) and the run's findings/ directory.
# Pin the Claude Code release with SK_TRIAGE_CLAUDE_VERSION in config/sastkit.conf.
FROM node:22-slim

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

WORKDIR /src
ENTRYPOINT ["python3", "/opt/triage/triage.py"]
