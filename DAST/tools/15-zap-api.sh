#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# ZAP API scan — endpoint-by-endpoint testing driven by an OpenAPI spec.
#
# Planned only when --api-spec was given. A crawler cannot find the routes of an
# API that has no links, so for anything JSON-shaped this is the tool that
# actually reaches the surface; the spidering full scan will not.
# shellcheck shell=bash disable=SC2034
tool_id="zap-api"
tool_name="OWASP ZAP (API scan)"
tool_reports_as="zap"
tool_scope="web"
tool_gate="apispec"
tool_image="$IMAGE_ZAP"
tool_precision=80
tool_desc="OpenAPI-driven active scan of every declared endpoint"
tool_memory="4g"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  [ -n "$API_SPEC" ] || return 5
  local spec="$API_SPEC"
  case "$spec" in /*) : ;; *) spec="$DK_ROOT/$spec" ;; esac
  [ -f "$spec" ] || { warn "API spec not found: $API_SPEC"; return 1; }
  local name="dk-$SI-zapapi-$host" rc=0 ext
  local wrk="$sdir/zapwrk"
  mkdir -p "$wrk"
  chmod 0777 "$wrk" 2>/dev/null || true
  # Throttle: same -z config as the full scan (10-zap.sh) - see there for why
  # it is built as an array element rather than a plain word-split string.
  local -a zopt=()
  local zcfg=""
  [ -n "${ZAP_THREADS_PER_HOST:-}" ] && zcfg="-config scanner.threadPerHost=$ZAP_THREADS_PER_HOST"
  [ "${ZAP_DELAY_MS:-0}" != "0" ] && zcfg="${zcfg:+$zcfg }-config scanner.delayInMs=$ZAP_DELAY_MS"
  [ -n "$zcfg" ] && zopt=(-z "$zcfg")
  docker_run "$name" "$IMAGE_ZAP" "$TMO_ZAP" "-v $wrk:/zap/wrk:rw -v $spec:/zap/wrk/api-spec:ro" "$sdir/$logf" \
    zap-api-scan.py -t /zap/wrk/api-spec -f openapi -I \
    -J "zap-$host-api.json" -x "zap-$host-api.xml" -r "zap-$host-api.html" \
    ${zopt[@]+"${zopt[@]}"} || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  for ext in json xml html; do
    [ -f "$wrk/zap-$host-api.$ext" ] && cp -f "$wrk/zap-$host-api.$ext" "$sdir/raw/zap-$host-api.$ext"
  done
  docker_cleanup "$name"
  rm -rf "$wrk"
  [ "$rc" -ne 0 ] && warn "zap api scan exited rc=$rc"
  return 0
}
