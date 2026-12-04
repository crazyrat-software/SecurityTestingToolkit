#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Nikto — the long tail of stale server files, default paths and bad methods.
#
# The noisiest tool in either kit, and deliberately kept: nothing else carries a
# decade of paths that used to exist somewhere. Its precision is scored
# accordingly, so a Nikto-only finding sorts below everything corroborated.
# shellcheck shell=bash disable=SC2034
tool_id="nikto"
tool_name="Nikto"
tool_reports_as="nikto"
tool_scope="web"
tool_gate="host"
tool_image="$IMAGE_WEBSCAN"
tool_precision=45
tool_desc="Stale files, default paths, dangerous methods, outdated components"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local name url i=0 rc found=0 tuning=""
  [ -n "$NIKTO_TUNING" ] && tuning="-Tuning $NIKTO_TUNING"
  for url in $(web_targets_for "$sdir" "$host"); do
    i=$((i + 1))
    # Throttle: a gap before every URL after the first - NIKTO_PAUSE only
    # spaces out tests within one run, not the separate runs in this loop.
    [ "$i" -gt 1 ] && [ "${WEB_TARGET_DELAY:-0}" != "0" ] && sleep "$WEB_TARGET_DELAY"
    name="dk-$SI-nikto-$host-$i"
    log "nikto scan: $url"
    rc=0
    docker_run "$name" "$IMAGE_WEBSCAN" "$TMO_NIKTO" "" "$sdir/$logf.$i" \
      nikto -h "$url" -Format json -output "/tmp/nikto-$i.json" \
      -Pause "$NIKTO_PAUSE" -maxtime "$NIKTO_MAXTIME" $tuning $NIKTO_EXTRA_ARGS || rc=$?
    [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
    docker_fetch "$name" "/tmp/nikto-$i.json" "$sdir/raw/nikto-$host-$i.json"
    docker_cleanup "$name"
    [ -f "$sdir/raw/nikto-$host-$i.json" ] && found=1
    [ "$rc" -ne 0 ] && [ "$rc" != "$RC_TIMEOUT" ] && warn "nikto exited rc=$rc for $url (see $logf.$i)"
  done
  [ "$found" = "1" ] || { warn "nikto produced no report for $host"; return 1; }
  return 0
}
