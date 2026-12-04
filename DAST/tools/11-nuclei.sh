#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Nuclei — community template matching against the same URLs ZAP is given.
#
# Independent of ZAP in both corpus and method: ZAP derives its attacks from
# what it crawled, Nuclei matches thousands of published templates. Where the
# two agree, the finding is worth acting on before anything either found alone.
# shellcheck shell=bash disable=SC2034
tool_id="nuclei"
tool_name="Nuclei"
tool_reports_as="nuclei"
tool_scope="web"
tool_gate="host"
tool_image="$IMAGE_NUCLEI"
tool_precision=75
tool_desc="Template-based scanning: exposures, misconfiguration, known CVEs"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local -a uargs=()
  local u
  for u in $(web_targets_for "$sdir" "$host"); do uargs+=("-u" "$u"); done
  [ "${#uargs[@]}" -gt 0 ] || uargs=(-u "https://$host/")
  local name="dk-$SI-nuclei-$host" rc=0
  docker_run "$name" "$IMAGE_NUCLEI" "$TMO_NUCLEI" "" "$sdir/$logf" \
    ${uargs[@]+"${uargs[@]}"} \
    -tags "$NUCLEI_TAGS" -severity "$NUCLEI_SEVERITY" -c "$NUCLEI_CONCURRENCY" \
    -rl "$NUCLEI_RATE_LIMIT" \
    -timeout "$NUCLEI_TIMEOUT" -retries "$NUCLEI_RETRIES" \
    -jle /tmp/nuclei.jsonl $NUCLEI_EXTRA_ARGS || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/nuclei.jsonl "$sdir/raw/nuclei-$host.jsonl"
  docker_cleanup "$name"
  [ "$rc" -ne 0 ] && warn "nuclei exited rc=$rc for $host"
  return 0
}
