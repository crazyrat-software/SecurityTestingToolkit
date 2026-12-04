#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# testssl.sh — a full TLS audit of each open mail service.
#
# Grades its own findings, and the grading is a direct observation of what the
# server negotiated rather than an inference, which is why it carries the
# highest precision in the kit alongside checkdmarc.
# shellcheck shell=bash disable=SC2034
tool_id="testssl"
tool_name="testssl.sh"
tool_reports_as="testssl.sh"
tool_scope="email"
tool_gate="host"
tool_image="$IMAGE_TESTSSL"
tool_precision=90
tool_desc="Protocols, ciphers, certificate and known TLS vulnerabilities per service"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local t p name rc n=0 all
  all="$(mail_targets_for "$sdir" "$host")
$TESTSSL_EXTRA_TARGETS"
  all="$(echo $all | tr ' ' '\n' | awk 'NF' | tr '\n' ' ')"
  [ -n "$all" ] || { log "no email ports open and no TESTSSL_EXTRA_TARGETS - skipping"; return 5; }
  for t in $all; do
    n=$((n + 1))
    p="${t##*:}"; p="${p%%/*}"
    case "$p" in ''|*[!0-9]*) p="$n" ;; esac
    name="dk-$SI-testssl-$host-$n"
    rc=0
    docker_run "$name" "$IMAGE_TESTSSL" "$TMO_TESTSSL" "" "$sdir/raw/testssl-$host-$p.json" \
      "$t" --format json $TESTSSL_EXTRA_ARGS || rc=$?
    [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
    docker_cleanup "$name"
    [ "$rc" -ne 0 ] && warn "testssl exited rc=$rc for $t"
  done
  return 0
}
