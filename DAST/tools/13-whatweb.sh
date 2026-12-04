#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# WhatWeb — what the application is built from.
#
# Contributes no vulnerabilities of its own; it contributes the context that
# makes everyone else's findings readable, and the version strings a reviewer
# needs in order to look up advisories by hand. Aggression 1 by default: it
# fingerprints from a single request rather than probing.
# shellcheck shell=bash disable=SC2034
tool_id="whatweb"
tool_name="WhatWeb"
tool_reports_as="whatweb"
tool_scope="web"
tool_gate="host"
tool_image="$IMAGE_WEBSCAN"
tool_precision=60
tool_desc="Technology and version fingerprinting"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local name url i=0 rc found=0
  for url in $(web_targets_for "$sdir" "$host"); do
    i=$((i + 1))
    [ "$i" -gt 1 ] && [ "${WEB_TARGET_DELAY:-0}" != "0" ] && sleep "$WEB_TARGET_DELAY"
    name="dk-$SI-whatweb-$host-$i"
    rc=0
    docker_run "$name" "$IMAGE_WEBSCAN" "$TMO_WHATWEB" "" "$sdir/$logf.$i" \
      whatweb -a "$WHATWEB_AGGRESSION" -t 1 --quiet --no-errors \
      --wait="$WHATWEB_WAIT" \
      --log-json="/tmp/whatweb-$i.json" $WHATWEB_EXTRA_ARGS "$url" || rc=$?
    [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
    docker_fetch "$name" "/tmp/whatweb-$i.json" "$sdir/raw/whatweb-$host-$i.json"
    docker_cleanup "$name"
    [ -f "$sdir/raw/whatweb-$host-$i.json" ] && found=1
    [ "$rc" -ne 0 ] && warn "whatweb exited rc=$rc for $url"
  done
  [ "$found" = "1" ] || { warn "whatweb produced no report for $host"; return 1; }
  return 0
}
