#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# subfinder — passive subdomain discovery across many public sources.
#
# Sends nothing to the target. That is what makes it the right first task: the
# attack surface is decided before a single packet reaches the client, and the
# operator gets to see and approve the widened scope.
# shellcheck shell=bash disable=SC2034
tool_id="subfinder"
tool_name="subfinder"
tool_reports_as="subfinder"
tool_scope="dns"
tool_gate="domain"
tool_recon=1
tool_image="$IMAGE_SUBFINDER"
tool_precision=80
tool_desc="Passive subdomain enumeration from public sources"

tool_run() {
  local sdir="$1" domain="$2" logf="$3"
  local name="dk-$SI-subfinder" rc=0
  docker_run "$name" "$IMAGE_SUBFINDER" "$TMO_RECON" "" "$sdir/$logf" \
    subfinder -d "$domain" -all -silent -json -o /tmp/sub.json $SUBFINDER_EXTRA_ARGS || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/sub.json "$sdir/raw/subfinder-$domain.json"
  docker_cleanup "$name"
  [ "$rc" -ne 0 ] && warn "subfinder exited rc=$rc"
  return 0
}
