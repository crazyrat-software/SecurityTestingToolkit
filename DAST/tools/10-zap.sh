#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# OWASP ZAP full scan — spider, then active scan, per discovered URL.
#
# The only tool in the kit that crawls the application and then attacks what it
# found, so it is also the slowest and the most visible in the target's logs.
# shellcheck shell=bash disable=SC2034
tool_id="zap"
tool_name="OWASP ZAP"
tool_reports_as="zap"
tool_scope="web"
tool_gate="host"
tool_image="$IMAGE_ZAP"
tool_precision=80
tool_desc="Spider plus active scan of every discovered web URL"
# ZAP is a JVM and will not start inside the kit's default memory ceiling.
tool_memory="4g"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local name url i=0 rc found=0 ext
  local wrk="$sdir/zapwrk"
  mkdir -p "$wrk"
  chmod 0777 "$wrk" 2>/dev/null || true
  # Throttle: ZAP_THREADS_PER_HOST/ZAP_DELAY_MS become a single -z argument
  # (its own ZAP active-scan config options), so it must stay one word - built
  # as an array element rather than left to the caller's word splitting.
  local -a zopt=()
  local zcfg=""
  [ -n "${ZAP_THREADS_PER_HOST:-}" ] && zcfg="-config scanner.threadPerHost=$ZAP_THREADS_PER_HOST"
  [ "${ZAP_DELAY_MS:-0}" != "0" ] && zcfg="${zcfg:+$zcfg }-config scanner.delayInMs=$ZAP_DELAY_MS"
  [ -n "$zcfg" ] && zopt=(-z "$zcfg")
  for url in $(web_targets_for "$sdir" "$host"); do
    i=$((i + 1))
    # Throttle: a gap before every URL after the first, not just within one -
    # each iteration is its own container/scan, invisible to ZAP_DELAY_MS.
    [ "$i" -gt 1 ] && [ "${WEB_TARGET_DELAY:-0}" != "0" ] && sleep "$WEB_TARGET_DELAY"
    name="dk-$SI-zap-$host-$i"
    log "ZAP full scan: $url"
    rc=0
    docker_run "$name" "$IMAGE_ZAP" "$TMO_ZAP" "-v $wrk:/zap/wrk:rw" "$sdir/$logf.$i" \
      zap-full-scan.py -t "$url" -m "$ZAP_SPIDER_MINS" \
      -J "zap-$host-$i.json" -x "zap-$host-$i.xml" -r "zap-$host-$i.html" \
      ${zopt[@]+"${zopt[@]}"} $ZAP_EXTRA_ARGS || rc=$?
    [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
    for ext in json xml html; do
      [ -f "$wrk/zap-$host-$i.$ext" ] && cp -f "$wrk/zap-$host-$i.$ext" "$sdir/raw/zap-$host-$i.$ext"
    done
    docker_cleanup "$name"
    [ -f "$sdir/raw/zap-$host-$i.json" ] && found=1
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ]; then
      warn "zap exited rc=$rc for $url (see $logf.$i)"
    fi
  done
  rm -rf "$wrk"   # the reports are in raw/ now; drop the ZAP session artifacts
  [ "$found" = "1" ] || { warn "ZAP produced no report for $host"; return 1; }
  return 0
}
