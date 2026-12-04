#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Trivy — SCA, secrets, IaC misconfiguration and licences in one pass, backed by
# Aqua's own advisory database. One of three independent vulnerability sources.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="trivy"
tool_name="Trivy"
tool_category="sca"
tool_image="$IMG_TRIVY"
tool_langs="any"
tool_net=1
tool_precision=85
tool_desc="Dependency CVEs, secrets, IaC misconfiguration, licence compliance"

tool_run() {
  local cache; cache="$(sk_cache_volume trivy)"

  local skips=""
  local d
  for d in $SK_EXCLUDES; do skips="$skips --skip-dirs $d"; done
  # .sastkitignore: "dir/" -> --skip-dirs, anything else -> --skip-files and
  # --skip-dirs. A bare name matches at any depth; a pattern with a slash is
  # relative to the scan root. Held in an array so the host shell does not
  # glob-expand `**` against sastkit's own working directory.
  local -a ign=()
  local p
  while IFS= read -r p; do
    case "$p" in
      */) p="${p%/}"; case "$p" in */*) ign+=(--skip-dirs "$p") ;; *) ign+=(--skip-dirs "**/$p") ;; esac ;;
      */*) ign+=(--skip-files "$p" --skip-dirs "$p") ;;
      *) ign+=(--skip-files "**/$p" --skip-dirs "**/$p") ;;
    esac
  done < <(sk_ignore_patterns)

  local dbflags=""
  [ "${SK_OFFLINE:-0}" = "1" ] && dbflags="--skip-db-update --skip-java-db-update --offline-scan"

  # Maven. Trivy resolves a pom.xml's dependencies from $HOME/.m2/repository and,
  # for anything missing, from Maven Central. The container's HOME is a fresh
  # tmpfs, so every scan started with an empty repository and downloaded the
  # whole tree again; Maven Central answers that with 429 and a 30 minute block,
  # and Trivy then aborts. Mount the operator's own repository read-only and
  # point HOME at it. SK_MAVEN_REPO: a directory, "none" to switch this off, or
  # empty to use ~/.m2/repository when it exists.
  local mvn="${SK_MAVEN_REPO:-}"
  [ -n "$mvn" ] || mvn="${HOME:-}/.m2/repository"
  if [ "$mvn" != "none" ] && [ -d "$mvn" ]; then
    case "$mvn" in
      *[[:space:]]*) warn "trivy: SK_MAVEN_REPO '$mvn' contains a space and cannot be mounted; Maven dependencies will be downloaded" ;;
      *)
        SK_EXTRA_MOUNTS="${SK_EXTRA_MOUNTS:-} $mvn:/mvnhome/.m2/repository:ro"
        SK_ENV_ARGS="${SK_ENV_ARGS:-} HOME=/mvnhome"
        export SK_EXTRA_MOUNTS SK_ENV_ARGS
        step "trivy: using the Maven repository at $mvn" ;;
    esac
  fi

  # JSON rather than SARIF: Trivy's SARIF flattens away the package/version/
  # fixed-version triple that the SCA half of the report is built on.
  _trivy_fs() {
    # shellcheck disable=SC2086
    sk_docker_run "$SK_CN" "$tool_net" "$cache" /cache "$tool_image" \
      --cache-dir /cache \
      fs /src \
        --scanners "${SK_TRIVY_SCANNERS:-vuln,secret,misconfig,license}" \
        --format json --output /out/trivy.json \
        --exit-code 0 --quiet --no-progress \
        $dbflags "$@" $skips \
        "${ign[@]+"${ign[@]}"}"
  }

  # A fatal Maven resolution error (Maven Central throttling the IP, a proxy in
  # the way, a dependency that cannot be fetched) used to cost the whole Trivy
  # result: no CVEs, secrets, misconfiguration or licences. Retry once without
  # remote Maven lookups, so everything Trivy can resolve from the local
  # repository, and every non-Java finding, is still reported.
  local rc=0
  _trivy_fs || rc=$?
  if [ "$rc" -ne 0 ] && [ ! -s "$SK_RAW/trivy.json" ] \
     && grep -qi "maven" "$SK_RAW/.$tool_id.log" 2>/dev/null; then
    : > "$SK_RAW/.$tool_id.log"
    warn "trivy: Maven dependency resolution failed; retrying without remote Maven lookups (Java dependencies not in the local Maven repository will be missing from Trivy's result — Grype and OSV still cover them)"
    rc=0
    _trivy_fs --offline-scan || rc=$?
  fi
  return "$rc"
}
