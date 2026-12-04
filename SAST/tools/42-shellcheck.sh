#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# ShellCheck — static analysis of shell scripts: quoting and word-splitting
# mistakes, unsafe `rm -rf "$var/"`, command substitution in the wrong place.
# Nothing else here reads .sh files as code (hadolint only sees the RUN lines of
# a Dockerfile), and install/deploy/CI scripts are where unquoted input becomes
# command injection.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="shellcheck"
tool_name="ShellCheck"
tool_category="sast"
tool_image="$IMG_SHELLCHECK"
tool_langs="shell"
tool_net=0
tool_precision=60
tool_desc="Shell script analysis (quoting, injection, unsafe expansion)"

# ShellCheck has no SARIF formatter; json1 is its richest machine format and the
# aggregator reads it directly (parse_shellcheck). Exit status 1 only means "there
# were findings".
tool_run() {
  local -a files
  local f d
  local -a prune=()
  for d in $SK_EXCLUDES; do prune+=(-name "$d" -o); done
  # .sastkitignore -> find -prune tests. A bare name matches at any depth, a
  # pattern with a slash is relative to the repo root.
  while IFS= read -r d; do
    d="${d%/}"
    case "$d" in */*) prune+=(-path "./$d" -o) ;; *) prune+=(-name "$d" -o) ;; esac
  done < <(sk_ignore_patterns)
  [ "${#prune[@]}" -eq 0 ] || unset 'prune[${#prune[@]}-1]'

  # Resolve the file list on the host; ShellCheck takes explicit paths.
  while IFS= read -r f; do
    [ -n "$f" ] && files+=("/src/${f#./}")
  done <<EOF
$(cd "$SK_REPO" && find . ${prune[@]+\( "${prune[@]}" \) -prune -o} -type f \
    \( -name '*.sh' -o -name '*.bash' -o -name '*.ksh' \) \
    -print 2>/dev/null | head -2000)
EOF

  if [ "${#files[@]}" -eq 0 ]; then
    step "shellcheck: no shell scripts found"
    printf '{"comments":[]}\n' > "$SK_RAW/shellcheck.json"
    return 0
  fi

  # --norc: a .shellcheckrc in the scanned repository must not be able to switch
  # checks off; the repository does not get to choose what is looked at.
  # -x follows `source`d files, which are read from the read-only /src.
  # -S sets the lowest severity reported (error|warning|info|style). The default,
  # warning, leaves out ShellCheck's info and style notes — chiefly SC2086
  # ("double quote to prevent globbing"), which is overwhelmingly harmless noise.
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    --norc -x -f json1 -S "${SK_SHELLCHECK_SEVERITY:-warning}" "${files[@]}" \
    > "$SK_RAW/shellcheck.json" 2>"$SK_RAW/.shellcheck.stderr" || true
}
