#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# wafw00f — is anything filtering the traffic the other web tools send?
#
# This is the tool that decides how the rest of the web scope should be read. If
# a WAF is in the path, every other web result is a lower bound: the absence of
# a finding may mean the request never arrived. The report says so on the
# finding itself rather than leaving the reader to remember.
# shellcheck shell=bash disable=SC2034
tool_id="wafw00f"
tool_name="wafw00f"
tool_reports_as="wafw00f"
tool_scope="web"
tool_gate="host"
tool_image="$IMAGE_WEBSCAN"
tool_precision=65
tool_desc="WAF and CDN fingerprinting, which sets how to read the other web results"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local name url i=0 rc found=0
  for url in $(web_targets_for "$sdir" "$host"); do
    i=$((i + 1))
    [ "$i" -gt 1 ] && [ "${WEB_TARGET_DELAY:-0}" != "0" ] && sleep "$WEB_TARGET_DELAY"
    name="dk-$SI-wafw00f-$host-$i"
    rc=0
    docker_run "$name" "$IMAGE_WEBSCAN" "$TMO_WAFW00F" "" "$sdir/$logf.$i" \
      wafw00f "$url" -f json -o "/tmp/wafw00f-$i.json" $WAFW00F_EXTRA_ARGS || rc=$?
    [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
    docker_fetch "$name" "/tmp/wafw00f-$i.json" "$sdir/raw/wafw00f-$host-$i.json"
    docker_cleanup "$name"
    [ -f "$sdir/raw/wafw00f-$host-$i.json" ] && found=1
    [ "$rc" -ne 0 ] && warn "wafw00f exited rc=$rc for $url"
  done
  [ "$found" = "1" ] || { warn "wafw00f produced no report for $host"; return 1; }
  return 0
}
