#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# dnsrecon — standard records, zone transfer, SRV, and dictionary brute force.
#
# Fans out into one task per record type in DNSRECON_TYPES, so a brute force
# that runs long can be paused or fail without costing the AXFR result that
# came before it. The AXFR task is the one worth watching: a successful zone
# transfer hands over the whole estate in a single answer.
# shellcheck shell=bash disable=SC2034
tool_id="dnsrecon"
tool_name="dnsrecon"
tool_reports_as="dnsrecon"
tool_scope="dns"
tool_gate="domain"
tool_fanout="DNSRECON_TYPES"
tool_recon=1
tool_image="$IMAGE_PYTOOLS"
tool_precision=80
tool_desc="Standard records, AXFR, SRV and dictionary brute force"

tool_run() {
  local sdir="$1" domain="$2" logf="$3" type="${4:-std}"
  local name="dk-$SI-dnsrecon-$type" rc=0
  case "$type" in
    brt)
      local wl="$DNSRECON_WORDLIST"
      if [ "$wl" = "builtin" ]; then
        docker_run "$name" "$IMAGE_PYTOOLS" "$TMO_DNS" "" "$sdir/$logf" \
          dnsrecon -d "$domain" -t brt \
          -D /opt/dastkit/subdomains-top1mil.txt \
          $DNSRECON_EXTRA_ARGS || rc=$?
      else
        case "$wl" in /*) : ;; *) wl="$DK_ROOT/$wl" ;; esac
        docker_run "$name" "$IMAGE_PYTOOLS" "$TMO_DNS" "-v $wl:/tmp/words.txt:ro" "$sdir/$logf" \
          dnsrecon -d "$domain" -t brt -D /tmp/words.txt $DNSRECON_EXTRA_ARGS || rc=$?
      fi
      ;;
    *)
      docker_run "$name" "$IMAGE_PYTOOLS" "$TMO_DNS" "" "$sdir/$logf" \
        dnsrecon -d "$domain" -t "$type" $DNSRECON_EXTRA_ARGS || rc=$?
      ;;
  esac
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_cleanup "$name"
  [ "$rc" -ne 0 ] && warn "dnsrecon ($type) exited rc=$rc"
  return 0
}
