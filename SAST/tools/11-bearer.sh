#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Bearer — dataflow-oriented SAST with a privacy/sensitive-data lens. Overlaps
# Semgrep on injection classes (useful corroboration) but is the only tool here
# that tracks PII reaching logs, third parties, or storage.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="bearer"
tool_name="Bearer"
tool_category="sast"
tool_image="$IMG_BEARER"
sk_bearer_vendor_image_runs || tool_image="$IMG_BEARER_LOCAL"
tool_langs="python javascript typescript ruby java php go"
tool_net=1
tool_precision=70
tool_desc="Dataflow SAST plus sensitive-data (PII/PHI) leak detection"

tool_run() {
  local cache; cache="$(sk_cache_volume bearer)"
  # /src is owned by another user and Bearer shells out to git, which refuses it
  # ("dubious ownership"); trust it through git's env-based config.
  SK_ENV_ARGS="BEARER_DISABLE_VERSION_CHECK=true GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/src"
  export SK_ENV_ARGS
  # The image runs as an unprivileged `runuser` that cannot write to /out.
  SK_RUN_USER=0
  export SK_RUN_USER

  local skips=""
  local d
  for d in $SK_EXCLUDES; do skips="${skips:+$skips,}$d"; done
  # .sastkitignore (--skip-path takes a comma-separated glob list).
  while IFS= read -r d; do
    case "$d" in *,*) warn "bearer: skipping .sastkitignore pattern containing a comma: $d"; continue ;; esac
    case "$d" in
      */) d="${d%/}"; case "$d" in */*) d="$d/**" ;; *) d="**/$d/**" ;; esac ;;
      */*) ;;
      *) d="**/$d" ;;
    esac
    skips="${skips:+$skips,}$d"
  done < <(sk_ignore_patterns)

  sk_docker_run "$SK_CN" "$tool_net" "$cache" /tmp/cache/bearer "$tool_image" \
    scan /src \
      --format sarif \
      --output /out/bearer.sarif \
      --scanner sast,secrets \
      --exit-code 0 \
      --disable-version-check \
      --quiet \
      ${skips:+--skip-path "$skips"}
}
