#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# mailenum — comparative account enumeration over SMTP, IMAP and POP3.
#
# Bundled with dastkit rather than borrowed, because the method matters: every
# candidate is compared against a control account that cannot exist, so the
# finding is a *difference* in the server's answers and not a guess about what
# a particular response code means. It never attempts a login.
# shellcheck shell=bash disable=SC2034
tool_id="mailenum"
tool_name="mailenum"
tool_reports_as="mailenum"
tool_scope="email"
tool_gate="host"
tool_image="$IMAGE_PYTOOLS"
tool_precision=60
tool_desc="VRFY/EXPN, IMAP and POP3 user enumeration against a control account"

tool_run() {
  local sdir="$1" host="$2" logf="$3"
  any_email_port "$sdir" "$host" || { log "no open email ports on $host - skipping"; return 5; }
  local wl="$USERENUM_WORDLIST"
  case "$wl" in /*) : ;; *) wl="$DK_ROOT/$wl" ;; esac
  local name="dk-$SI-mailenum-$host" rc=0
  docker_run "$name" "$IMAGE_PYTOOLS" "$TMO_MAIL_ENUM" "-v $wl:/tmp/users.txt:ro" "$sdir/$logf" \
    python3 /opt/dastkit/mailenum.py --host "$host" \
      --users /tmp/users.txt --timeout "$USERENUM_TIMEOUT" \
      --output "/tmp/mailenum-$host.json" || rc=$?
  [ "$rc" = "$RC_PAUSE" ] && { docker_cleanup "$name"; return 3; }
  docker_fetch "$name" "/tmp/mailenum-$host.json" "$sdir/raw/mailenum-$host.json"
  docker_cleanup "$name"
  [ "$rc" -ne 0 ] && warn "mailenum exited rc=$rc for $host"
  return 0
}
