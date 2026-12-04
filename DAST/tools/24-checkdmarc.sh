#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# checkdmarc — the domain's published mail posture: SPF, DMARC, MTA-STS, DNSSEC.
#
# A per-domain check rather than a per-host one, and the only tool here that
# reads policy rather than probing a service. What it reports is what the domain
# owner published, so there is nothing to infer and its precision is the highest
# in the kit.
# shellcheck shell=bash disable=SC2034
tool_id="checkdmarc"
tool_name="checkdmarc"
tool_reports_as="checkdmarc"
tool_scope="email"
tool_gate="domain"
tool_image="$IMAGE_PYTOOLS"
tool_precision=90
tool_desc="SPF, DKIM, DMARC, MTA-STS, TLS-RPT and DNSSEC posture for the domain"

tool_run() {
  local sdir="$1" domain="$2" logf="$3"
  local name="dk-$SI-checkdmarc" rc=0
  docker_run "$name" "$IMAGE_PYTOOLS" "$TMO_CHECKDMARC" "" "$sdir/$logf" \
    sh -c "checkdmarc -f json -w '$CHECKDMARC_WAIT' $CHECKDMARC_EXTRA_ARGS '$domain' > /tmp/checkdmarc.json 2>/dev/null" || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/checkdmarc.json "$sdir/raw/checkdmarc-$domain.json"
  docker_cleanup "$name"
  [ "$rc" -ne 0 ] && warn "checkdmarc exited rc=$rc for $domain"
  return 0
}
