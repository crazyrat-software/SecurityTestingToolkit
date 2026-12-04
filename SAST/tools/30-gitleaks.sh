#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Gitleaks — entropy plus ~150 provider-specific patterns, over the working tree
# and, when a .git directory is present, the history as well. A rotated secret
# still living in an old commit is the case this catches and file scanners miss.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="gitleaks"
tool_name="Gitleaks"
tool_category="secrets"
tool_image="$IMG_GITLEAKS"
tool_langs="any"
tool_net=0
tool_precision=70
tool_desc="Hard-coded secret detection across the tree and git history"

tool_run() {
  local rc=0

  # .sastkitignore: gitleaks has no path-exclude flag, only config allowlists, so
  # write a config into the run's raw dir (mounted at /out) that extends the
  # repo's own .gitleaks.toml when it has one, otherwise the built-in rules, and
  # adds the ignored paths as an allowlist.
  local -a cfg=()
  local p re paths=""
  while IFS= read -r p; do
    re="$(sk_ignore_regex "$p")"
    paths="${paths:+$paths, }'''$re'''"
  done < <(sk_ignore_patterns)
  if [ -n "$paths" ]; then
    {
      echo '[extend]'
      if [ -f "$SK_REPO/.gitleaks.toml" ]; then echo 'path = "/src/.gitleaks.toml"'
      else echo 'useDefault = true'; fi
      echo '[allowlist]'
      echo 'description = "sastkit: .sastkitignore"'
      echo "paths = [$paths]"
    } > "$SK_RAW/.gitleaks-sastkit.toml"
    cfg=(--config /out/.gitleaks-sastkit.toml)
  fi

  # Working tree.
  if ! sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
        dir /src "${cfg[@]+"${cfg[@]}"}" --report-format sarif --report-path /out/gitleaks.sarif \
        --no-banner --exit-code 0 --redact; then
    docker rm -f "$SK_CN" >/dev/null 2>&1
    # Pre-8.19 CLI.
    sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
      detect --source /src --no-git "${cfg[@]+"${cfg[@]}"}" \
      --report-format sarif --report-path /out/gitleaks.sarif \
      --no-banner --exit-code 0 --redact || rc=$?
  fi

  # History, if there is one. Separate report so the aggregator can tell a live
  # secret from a historical one.
  if [ -d "$SK_REPO/.git" ]; then
    docker rm -f "$SK_CN" >/dev/null 2>&1
    sk_docker_run "$SK_CN-git" "$tool_net" "" "" "$tool_image" \
      git /src "${cfg[@]+"${cfg[@]}"}" --report-format sarif --report-path /out/gitleaks-history.sarif \
      --no-banner --exit-code 0 --redact >/dev/null 2>&1 || true
  fi

  return "$rc"
}
