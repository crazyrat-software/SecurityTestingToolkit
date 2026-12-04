#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# nmap NSE against the nameservers — SRV enumeration, recursion, zone transfer.
#
# The third independent opinion on AXFR, alongside dnsrecon and dnsx. Three
# tools asking the same question of the same nameservers is not redundancy: they
# ask it differently, and a server that refuses one sometimes answers another.
# shellcheck shell=bash disable=SC2034
tool_id="nmap-dns"
tool_name="nmap NSE (dns)"
tool_reports_as="nmap"
tool_scope="dns"
tool_gate="domain"
tool_image="$IMAGE_NMAP"
tool_precision=85
tool_desc="SRV enumeration, server version, recursion and zone transfer checks"

tool_run() {
  local sdir="$1" domain="$2" logf="$3"
  local name="dk-$SI-nmapdns" rc=0
  docker_run "$name" "$IMAGE_NMAP" "$TMO_DNS" "" "$sdir/$logf" \
    nmap -Pn --script "$NMAP_DNS_SCRIPTS" -oX /tmp/dns.xml "$domain" $NMAP_DNS_EXTRA || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/dns.xml "$sdir/raw/nmap-dns-$domain.xml"
  docker_cleanup "$name"
  return 0
}
