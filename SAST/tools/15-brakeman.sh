#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Brakeman — Rails-aware taint analysis. Gated on an actual Rails app because
# it is both useless and noisy on plain Ruby.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="brakeman"
tool_name="Brakeman"
tool_category="sast"
tool_image="$IMG_BRAKEMAN"
tool_langs="rails"
tool_net=0
tool_precision=70
tool_desc="Ruby on Rails static analysis"

tool_run() {
  # .sastkitignore -> --skip-files. Brakeman takes literal app-relative paths only
  # (directories end in "/"), so globs cannot be expressed and are skipped.
  local skips="" p
  while IFS= read -r p; do
    case "$p" in
      *[\*\?\[\,]*) debug "brakeman: .sastkitignore glob not supported: $p"; continue ;;
    esac
    skips="${skips:+$skips,}$p"
  done < <(sk_ignore_patterns)

  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    -p /src \
      -f sarif -o /out/brakeman.sarif \
      --force-scan --no-exit-on-warn --no-exit-on-error --no-progress \
      ${skips:+--skip-files "$skips"}
}
