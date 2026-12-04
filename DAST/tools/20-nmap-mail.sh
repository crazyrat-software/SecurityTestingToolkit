#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# nmap NSE against the mail services — the checks that need a protocol dialogue.
#
# smtp-open-relay and smtp-enum-users are the two findings in the email scope
# that matter most and that nothing else in the kit can produce, because both
# require speaking SMTP rather than observing it.
# shellcheck shell=bash disable=SC2034
tool_id="nmap-mail"
tool_name="nmap NSE (mail)"
tool_reports_as="nmap"
tool_scope="email"
tool_gate="host"
tool_image="$IMAGE_NMAP"
tool_precision=85
tool_desc="Open relay, user enumeration, STARTTLS and IMAP/POP protocol probes"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  any_email_port "$sdir" "$host" || { log "no open email ports on $host - skipping"; return 5; }
  local name="dk-$SI-nmapmail-$host" rc=0
  docker_run "$name" "$IMAGE_NMAP" "$TMO_NMAP" "" "$sdir/$logf" \
    nmap -Pn -sT -p "$EMAIL_PORTS" --script "$NMAP_MAIL_SCRIPTS" \
    -oX /tmp/mail.xml "$host" $NMAP_MAIL_EXTRA || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" /tmp/mail.xml "$sdir/raw/nmap-mail-$host.xml"
  docker_cleanup "$name"
  return 0
}
