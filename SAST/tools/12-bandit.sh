#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Bandit — Python-specific AST checks. Narrower than Semgrep but catches a
# different slice (weak crypto choices, subprocess/shell patterns, assert use).
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="bandit"
tool_name="Bandit"
tool_category="sast"
tool_image="$IMG_BANDIT"
tool_langs="python"
tool_net=0
tool_precision=60
tool_desc="Python AST security linter"

tool_run() {
  local skips=""
  local d
  for d in $SK_EXCLUDES; do skips="${skips:+$skips,}/src/$d"; done
  # .sastkitignore (-x takes comma-separated fnmatch globs, where * crosses "/").
  while IFS= read -r d; do
    case "$d" in *,*) warn "bandit: skipping .sastkitignore pattern containing a comma: $d"; continue ;; esac
    d="${d%/}"
    # bandit joins relative patterns onto its working directory, so patterns are
    # given as /src/... A bare name also gets /src/*/name for any depth.
    case "$d" in */*) skips="${skips:+$skips,}/src/$d" ;; *) skips="${skips:+$skips,}/src/$d,/src/*/$d" ;; esac
  done < <(sk_ignore_patterns)

  # The image's entrypoint is bandit itself.
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    -r /src \
      -f sarif -o /out/bandit.sarif \
      --exit-zero \
      ${skips:+-x "$skips"}
}
