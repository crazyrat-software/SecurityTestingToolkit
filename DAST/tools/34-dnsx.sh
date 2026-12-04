#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dnsx — fast, rate-limited validation of the record set.
#
# Reads the same zone dnsrecon and nmap read, independently, so the three can be
# compared in the report. DNSX_RATELIMIT is a throttle on the resolver, not on
# the client's servers, but it is still the polite default.
# shellcheck shell=bash disable=SC2034
tool_id="dnsx"
tool_name="dnsx"
tool_reports_as="dnsx"
tool_scope="dns"
tool_gate="domain"
tool_image="$IMAGE_DNSX"
tool_precision=85
tool_desc="Record enumeration and validation, rate limited"

tool_run() {
  local sdir="$1" domain="$2" logf="$3"
  local inp="$sdir/raw/dnsx-input-$domain.txt"
  printf '%s\n' "$domain" > "$inp"
  local name="dk-$SI-dnsx" rc=0
  docker_run "$name" "$IMAGE_DNSX" "$TMO_DNSX" "-v $inp:/tmp/in.txt:ro" "$sdir/$logf" \
    -l /tmp/in.txt -recon -json -rl "$DNSX_RATELIMIT" -silent -o /tmp/dnsx.jsonl \
    $DNSX_EXTRA_ARGS || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/dnsx.jsonl "$sdir/raw/dnsx-$domain.jsonl"
  docker_cleanup "$name"
  [ "$rc" -ne 0 ] && warn "dnsx exited rc=$rc for $domain"
  return 0
}
