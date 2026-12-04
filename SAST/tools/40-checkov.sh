#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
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
  # .sastkitignore -> --skip-path (a regex). An array: the regexes contain glob
  # characters the host shell must not expand.
  local -a ign=()
  # Wildcard entries (*.min.js, *_test.go) are NOT passed: checkov's Terraform
  # module finder does '|'.join(f"({paths})"), which joins the pattern character
  # by character, so any quantifier (`*`) lands right after a `|` and raises
  # `re.error: nothing to repeat`. The crash orphans the forked workers, which
  # then hang until the tool timeout / OOM kill. Directory entries are safe.
  while IFS= read -r d; do
    case "$d" in *[\*\?]*) continue ;; esac
    ign+=(--skip-path "$(sk_ignore_regex "$d")")
  done < <(sk_ignore_patterns)

  local off=""
  [ "${SK_OFFLINE:-0}" = "1" ] && off="--skip-download"

  # The vendor image's entrypoint is a GitHub Actions shim that reads INPUT_*
  # variables; call checkov itself.
  SK_ENTRYPOINT=checkov
  export SK_ENTRYPOINT

  # numpy (a checkov dependency) probes CPU features at import and dies with
  # SIGILL (exit 132) on arm64 cores that advertise SME, with no output at all.
  # Pinning OpenBLAS to baseline ARMv8 avoids it and is harmless elsewhere.
  SK_ENV_ARGS="OPENBLAS_CORETYPE=ARMV8"
  export SK_ENV_ARGS

  # Checkov always prints its banner and CLI summary to stdout, so redirecting
  # stdout does not yield clean SARIF. Write to a file inside /out instead —
  # `--output-file-path console` is read as a *directory* named "console", which
  # then fails against the read-only mount.
  # shellcheck disable=SC2086
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    -d /src -o sarif --output-file-path /out \
      --soft-fail --compact --quiet $off $skips "${ign[@]+"${ign[@]}"}" \
    > "$SK_RAW/.checkov.stdout" 2>"$SK_RAW/.checkov.stderr"
  local rc=$?

  # Surface what checkov said in the tool log (raw/.checkov.log); before, it was
  # captured into side files nobody reads, so a crash left an empty log.
  [ -s "$SK_RAW/.checkov.stderr" ] && cat "$SK_RAW/.checkov.stderr"
  [ -s "$SK_RAW/.checkov.stdout" ] && cat "$SK_RAW/.checkov.stdout"
  [ "$rc" -eq 132 ] && echo "checkov crashed with SIGILL (illegal instruction): the image's native libraries do not support this CPU"

  # Checkov names it results_sarif.sarif; the aggregator keys parsers off the stem.
  if [ -f "$SK_RAW/results_sarif.sarif" ]; then
    mv -f "$SK_RAW/results_sarif.sarif" "$SK_RAW/checkov.sarif"
  fi
  return $rc
}
