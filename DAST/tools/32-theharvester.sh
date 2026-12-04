#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# theHarvester — OSINT: certificate transparency, passive DNS, public datasets.
#
# Overlaps subfinder by design and disagrees with it often, because the two draw
# on different corpora. Also passive: nothing reaches the target.
# shellcheck shell=bash disable=SC2034
tool_id="theharvester"
tool_name="theHarvester"
tool_reports_as="theHarvester"
tool_scope="dns"
tool_gate="domain"
tool_recon=1
tool_image="$IMAGE_THEHARVESTER"
tool_precision=55
tool_desc="Passive OSINT host and asset discovery"

tool_run() {
  local sdir="$1" domain="$2" logf="$3"
  local name="dk-$SI-theharvester" rc=0
  docker_run "$name" "$IMAGE_THEHARVESTER" "$TMO_RECON" "" "$sdir/$logf" \
    theHarvester -d "$domain" -b "$THEHARVESTER_SOURCES" \
    -l "$THEHARVESTER_LIMIT" -f /tmp/th $THEHARVESTER_EXTRA_ARGS || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/th.json "$sdir/raw/theharvester-$domain.json"
  docker_cleanup "$name"
  [ "$rc" -ne 0 ] && warn "theHarvester exited rc=$rc"
  return 0
}
