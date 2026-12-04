#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# hadolint — Dockerfile linting. Overlaps Checkov and Trivy on a few rules; its
# own contribution is the shell-level checks (embedded ShellCheck) inside RUN
# instructions, which nothing else here looks at.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="hadolint"
tool_name="hadolint"
tool_category="iac"
tool_image="$IMG_HADOLINT"
tool_langs="docker"
tool_net=0
tool_precision=55
tool_desc="Dockerfile linting including embedded shell checks"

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

  # Resolve the file list on the host; hadolint takes explicit paths.
  while IFS= read -r f; do
    [ -n "$f" ] && files+=("/src/${f#./}")
  done <<EOF
$(cd "$SK_REPO" && find . ${prune[@]+\( "${prune[@]}" \) -prune -o} -type f \
    \( -name 'Dockerfile' -o -name 'Dockerfile.*' -o -name '*.Dockerfile' -o -name 'Containerfile' \) \
    -print 2>/dev/null | head -200)
EOF

  if [ "${#files[@]}" -eq 0 ]; then
    step "hadolint: no Dockerfiles found"
    printf '[]\n' > "$SK_RAW/hadolint.json"
    return 0
  fi

  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    hadolint --format sarif "${files[@]}" \
    > "$SK_RAW/hadolint.sarif" 2>"$SK_RAW/.hadolint.stderr" || true
}
