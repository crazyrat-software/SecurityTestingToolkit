#!/usr/bin/env bash
# Checkov — the deepest IaC policy set here (Terraform, CloudFormation, K8s,
# Helm, ARM, Dockerfile, GitHub Actions), including graph checks that need
# cross-resource context rather than single-file pattern matching.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="checkov"
tool_name="Checkov"
tool_category="iac"
tool_image="$IMG_CHECKOV"
tool_langs="terraform kubernetes docker cloudformation"
tool_net=1
tool_precision=75
tool_desc="Infrastructure-as-code policy checks"

tool_run() {
  local skips=""
  local d
  for d in $SK_EXCLUDES; do skips="$skips --skip-path $d"; done

  local off=""
  [ "${SK_OFFLINE:-0}" = "1" ] && off="--skip-download"

  # The vendor image's entrypoint is a GitHub Actions shim that reads INPUT_*
  # variables; call checkov itself.
  SK_ENTRYPOINT=checkov
  export SK_ENTRYPOINT

  # Checkov always prints its banner and CLI summary to stdout, so redirecting
  # stdout does not yield clean SARIF. Write to a file inside /out instead —
  # `--output-file-path console` is read as a *directory* named "console", which
  # then fails against the read-only mount.
  # shellcheck disable=SC2086
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    -d /src -o sarif --output-file-path /out \
      --soft-fail --compact --quiet $off $skips \
    > "$SK_RAW/.checkov.stdout" 2>"$SK_RAW/.checkov.stderr"
  local rc=$?

  # Checkov names it results_sarif.sarif; the aggregator keys parsers off the stem.
  if [ -f "$SK_RAW/results_sarif.sarif" ]; then
    mv -f "$SK_RAW/results_sarif.sarif" "$SK_RAW/checkov.sarif"
  fi
  return $rc
}
