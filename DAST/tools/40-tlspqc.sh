#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# tlspqc — TLS posture and post-quantum readiness of every TLS port.
#
# The question it answers is the one a 2026 reader asks first: is the key
# exchange protected against a quantum computer *today*? Traffic recorded now
# can be decrypted later ("harvest now, decrypt later") unless the handshake
# used a hybrid ML-KEM group such as X25519MLKEM768. The probe is a stock
# OpenSSL 3.5 client, so every answer is what the server actually negotiated,
# which is why it carries the same precision as testssl.sh.
#
# It covers https, the implicit-TLS mail ports, and smtp/imap/pop3 through
# STARTTLS — the ports the nmap probe found open, plus TLSPQC_EXTRA_PORTS.
# shellcheck shell=bash disable=SC2034
tool_id="tlspqc"
tool_name="tlspqc"
tool_reports_as="tlspqc"
tool_scope="tls"
tool_gate="host"
tool_image="$IMAGE_TLSPROBE"
tool_precision=90
tool_desc="Post-quantum (ML-KEM) key exchange, TLS versions and certificate per TLS port"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  local port mode name rc found=0 n=0 targets
  targets="$(tls_targets_for "$sdir" "$host")"
  [ -n "$targets" ] || { log "no TLS ports open on $host - skipping"; return 5; }
  while read -r port mode; do
    [ -n "$port" ] || continue
    n=$((n + 1))
    [ "$mode" = "-" ] && mode=""
    name="dk-$SI-tlspqc-$host-$port"
    rc=0
    docker_run "$name" "$IMAGE_TLSPROBE" "$TMO_TLSPQC" "" "$sdir/$logf.$port" \
      --host "$host" --port "$port" ${mode:+--starttls "$mode"} \
      --timeout "$TLSPQC_HANDSHAKE_TIMEOUT" --output /tmp/tlspqc.json || rc=$?
    [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
    docker_fetch "$name" /tmp/tlspqc.json "$sdir/raw/tlspqc-$host-$port.json"
    docker_cleanup "$name"
    [ -f "$sdir/raw/tlspqc-$host-$port.json" ] && found=1
    [ "$rc" -ne 0 ] && warn "tlspqc exited rc=$rc for $host:$port"
  done <<EOT
$targets
EOT
  [ "$found" = "1" ] || { warn "tlspqc produced no report for $host"; return 1; }
  return 0
}
