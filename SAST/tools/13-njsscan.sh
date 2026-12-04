#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# njsscan — Node/Express-aware rules (template injection, insecure middleware
# configuration, Express-specific sinks) that generic rulesets tend to miss.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="njsscan"
tool_name="njsscan"
tool_category="sast"
tool_image="$IMG_NJSSCAN"
tool_langs="javascript typescript"
tool_net=0
tool_precision=60
tool_desc="Node.js / Express security linter"

tool_run() {
  # .sastkitignore -> a generated njsscan config (-c) whose `ignore-paths` are
  # substrings matched against each file's path. Directories become "/name/",
  # globs njsscan cannot express (anything but a leading "*") are skipped. A repo's
  # own .njsscan is kept and extended, unless it already sets ignore-paths.
  local -a cfg=()
  local p lines=""
  while IFS= read -r p; do
    case "$p" in
      */) p="/${p%/}/"; p="${p#//}" ;;
      \**) p="${p#\*}" ;;
      *) p="/$p" ;;
    esac
    case "$p" in
      *[\*\?\[\"\'\#:]*) debug "njsscan: .sastkitignore pattern not supported: $p"; continue ;;
    esac
    lines="$lines  - \"$p\"
"
  done < <(sk_ignore_patterns)
  if [ -n "$lines" ]; then
    local f="$SK_RAW/.njsscan-sastkit"
    if [ -f "$SK_REPO/.njsscan" ]; then
      if grep -q '^ignore-paths:' "$SK_REPO/.njsscan"; then
        warn "njsscan: the repo's .njsscan already sets ignore-paths; .sastkitignore not applied to njsscan"
        lines=""
      else
        cp "$SK_REPO/.njsscan" "$f" && printf '\nignore-paths:\n%s' "$lines" >> "$f"
      fi
    else
      printf -- '---\nignore-paths:\n%s' "$lines" > "$f"
    fi
    [ -z "$lines" ] || cfg=(-c /out/.njsscan-sastkit)
  fi

  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    --sarif -o /out/njsscan.sarif "${cfg[@]+"${cfg[@]}"}" /src
}
