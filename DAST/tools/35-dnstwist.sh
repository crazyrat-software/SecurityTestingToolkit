#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dnstwist — registered look-alike domains.
#
# The only task in the kit that is not about the target at all: it queries the
# permutations, not the client's servers. What it finds is somebody else's
# infrastructure, which is exactly why it belongs in the report.
# shellcheck shell=bash disable=SC2034
tool_id="dnstwist"
tool_name="dnstwist"
tool_reports_as="dnstwist"
tool_scope="dns"
tool_gate="domain"
tool_image="$IMAGE_PYTOOLS"
tool_precision=70
tool_desc="Typosquat and homoglyph domains that are registered and resolve"

tool_run() {
  local sdir="$1" domain="$2" logf="$3"
  local reg="" fz=""
  [ "$DNSTWIST_REGISTERED" = "1" ] && reg="-r"
  [ -n "$DNSTWIST_FUZZERS" ] && fz="--fuzzers $DNSTWIST_FUZZERS"
  local name="dk-$SI-dnstwist" rc=0
  docker_run "$name" "$IMAGE_PYTOOLS" "$TMO_DNSTWIST" "" "$sdir/$logf" \
    dnstwist -f json -t "$DNSTWIST_THREADS" $reg $fz -o /tmp/dnstwist.json \
    $DNSTWIST_EXTRA_ARGS "$domain" || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/dnstwist.json "$sdir/raw/dnstwist-$domain.json"
  docker_cleanup "$name"
  [ "$rc" -ne 0 ] && [ "$rc" != "$RC_TIMEOUT" ] && warn "dnstwist exited rc=$rc for $domain"
  return 0
}
