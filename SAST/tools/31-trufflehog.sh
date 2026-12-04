#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# TruffleHog — a detector set largely disjoint from Gitleaks', so agreement
# between the two is a strong signal and disagreement is worth a human look.
#
# Live verification is OFF by default and network access is withheld to enforce
# it: verification works by *sending the discovered credential to the provider*,
# which is an outbound disclosure of your secret to a third party. Opt in with
# SK_TRUFFLEHOG_VERIFY=1 only when that is acceptable.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="trufflehog"
tool_name="TruffleHog"
tool_category="secrets"
tool_image="$IMG_TRUFFLEHOG"
tool_langs="any"
tool_net=0
tool_precision=65
tool_desc="Credential detection with 800+ provider detectors"

tool_run() {
  local verify="--no-verification"
  if [ "${SK_TRUFFLEHOG_VERIFY:-0}" = "1" ]; then
    verify=""
    tool_net=1
    warn "trufflehog: live verification enabled — discovered credentials will be sent to their providers"
  fi

  # .sastkitignore -> --exclude-paths, a file of regexes. Written into the run's
  # raw dir (mounted at /out); dot-files there are not read as scanner output.
  local p xfile="" xargs_=()
  while IFS= read -r p; do
    sk_ignore_regex "$p" >> "$SK_RAW/.trufflehog-exclude.txt"
    xfile=/out/.trufflehog-exclude.txt
  done < <(sk_ignore_patterns)
  [ -z "$xfile" ] || xargs_=(--exclude-paths "$xfile")

  # NDJSON on stdout; the redirect happens on the host, so the container needs
  # no writable mount of its own for this one.
  # shellcheck disable=SC2086
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    filesystem /src --json --no-update $verify "${xargs_[@]+"${xargs_[@]}"}" \
    > "$SK_RAW/trufflehog.jsonl" 2>"$SK_RAW/.trufflehog.stderr"
}
