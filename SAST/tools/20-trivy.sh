#!/usr/bin/env bash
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

  local dbflags=""
  [ "${SK_OFFLINE:-0}" = "1" ] && dbflags="--skip-db-update --skip-java-db-update --offline-scan"

  # JSON rather than SARIF: Trivy's SARIF flattens away the package/version/
  # fixed-version triple that the SCA half of the report is built on.
  # shellcheck disable=SC2086
  sk_docker_run "$SK_CN" "$tool_net" "$cache" /cache "$tool_image" \
    --cache-dir /cache \
    fs /src \
      --scanners "${SK_TRIVY_SCANNERS:-vuln,secret,misconfig,license}" \
      --format json --output /out/trivy.json \
      --exit-code 0 --quiet --no-progress \
      $dbflags $skips
}
