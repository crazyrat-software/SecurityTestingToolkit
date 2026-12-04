#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# swaks — what the SMTP service actually advertises, negotiated live.
#
# Always --quit-after AUTH: the session ends before MAIL FROM, so no message is
# ever sent. This is capability testing, not relay testing, and the transcript
# it keeps is the evidence for the STARTTLS and AUTH findings the report draws
# from it.
# shellcheck shell=bash disable=SC2034
tool_id="swaks"
tool_name="swaks"
tool_reports_as="swaks"
tool_scope="email"
tool_gate="host"
tool_image="$IMAGE_WEBSCAN"
tool_precision=85
tool_desc="ESMTP capability and AUTH mechanism probe, with the full transcript"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  any_email_port "$sdir" "$host" || { log "no open email ports on $host - skipping"; return 5; }
  local t p scheme name rc n=0 tlsflag
  for t in $(mail_targets_for "$sdir" "$host"); do
    scheme="${t%%://*}"
    case "$scheme" in smtp|smtps) : ;; *) continue ;; esac
    p="${t##*:}"
    n=$((n + 1))
    # smtps = implicit TLS (--tlsc); smtp = opportunistic STARTTLS.
    if [ "$scheme" = "smtps" ]; then tlsflag="--tlsc"; else tlsflag="--tls-optional"; fi
    name="dk-$SI-swaks-$host-$n"
    rc=0
    docker_run "$name" "$IMAGE_WEBSCAN" "$TMO_SWAKS" "" "$sdir/raw/swaks-$host-$p.txt" \
      swaks --server "$host" --port "$p" $tlsflag --quit-after AUTH \
      --timeout 30 -f "probe@example.com" -t "postmaster@$host" \
      $SWAKS_EXTRA_ARGS || rc=$?
    [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
    docker_cleanup "$name"
    [ "$rc" -ne 0 ] && warn "swaks exited rc=$rc for $t"
  done
  [ "$n" -gt 0 ] || { log "no SMTP ports open on $host - skipping swaks"; return 5; }
  return 0
}
