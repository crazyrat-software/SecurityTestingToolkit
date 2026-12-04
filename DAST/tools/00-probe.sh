#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# nmap port probe — the task every other task is planned from.
#
# A TCP connect scan (-sT), deliberately: a SYN scan needs CAP_NET_RAW, and the
# whole point of the container profile is that no dastkit tool has it. -Pn skips
# host discovery, because a host that does not answer a ping still answers on
# 443 more often than not.
# shellcheck shell=bash disable=SC2034  # every tool_* field is read after sourcing
tool_id="probe"
tool_name="nmap (port probe)"
tool_reports_as="nmap"
tool_scope="probe"
tool_gate="host"
tool_image="$IMAGE_NMAP"
tool_precision=85
tool_desc="TCP connect scan of the web and email port lists"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local name="dk-$SI-probe-$host" rc=0
  docker_run "$name" "$IMAGE_NMAP" "$TMO_PROBE" "" "$sdir/$logf" \
    nmap -Pn -sT -p "$PROBE_PORTS" -oX /tmp/ports.xml "$host" || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/ports.xml "$sdir/raw/nmap-probe-$host.xml"
  docker_cleanup "$name"
  [ -f "$sdir/raw/nmap-probe-$host.xml" ] || { warn "probe produced no output for $host"; return 1; }
  return 0
}
