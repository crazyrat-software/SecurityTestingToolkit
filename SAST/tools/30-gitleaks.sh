#!/usr/bin/env bash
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

  # Working tree.
  if ! sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
        dir /src --report-format sarif --report-path /out/gitleaks.sarif \
        --no-banner --exit-code 0 --redact; then
    docker rm -f "$SK_CN" >/dev/null 2>&1
    # Pre-8.19 CLI.
    sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
      detect --source /src --no-git \
      --report-format sarif --report-path /out/gitleaks.sarif \
      --no-banner --exit-code 0 --redact || rc=$?
  fi

  # History, if there is one. Separate report so the aggregator can tell a live
  # secret from a historical one.
  if [ -d "$SK_REPO/.git" ]; then
    docker rm -f "$SK_CN" >/dev/null 2>&1
    sk_docker_run "$SK_CN-git" "$tool_net" "" "" "$tool_image" \
      git /src --report-format sarif --report-path /out/gitleaks-history.sarif \
      --no-banner --exit-code 0 --redact >/dev/null 2>&1 || true
  fi

  return "$rc"
}
