#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Reverse DNS — the whole of the DNS scope when the target is a bare IP.
#
# Planned only when no domain is known, because every other DNS task needs a
# zone to ask about. It is here so that "dns scope, IP target" produces a
# recorded answer rather than an empty section.
# shellcheck shell=bash disable=SC2034
tool_id="reverse"
tool_name="reverse DNS"
tool_reports_as="reverse"
tool_scope="dns"
tool_gate="nodomain"
tool_image="$IMAGE_PYTOOLS"
tool_precision=70
tool_desc="PTR lookup, when the target is an address and no domain was given"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local name="dk-$SI-reverse" rc=0
  docker_run "$name" "$IMAGE_PYTOOLS" "$TMO_DNS" "" "$sdir/$logf" \
    python3 -c 'import socket,sys
try:
    print("reverse lookup for", sys.argv[1], "->", socket.gethostbyaddr(sys.argv[1]))
except Exception as e:
    print("no reverse DNS record for", sys.argv[1], "(", e, ")")' "$host" || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_cleanup "$name"
  return 0
}
