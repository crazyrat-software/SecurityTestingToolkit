#!/usr/bin/env bash
# Syft — produces the SBOM. Not a scanner: its job is the inventory that makes
# the SCA findings auditable, and the artefact you hand to anyone asking "what
# is actually in this build".
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="syft"
tool_name="Syft"
tool_category="sbom"
tool_image="$IMG_SYFT"
tool_langs="any"
tool_net=0
tool_precision=0
tool_desc="Software bill of materials (CycloneDX + SPDX)"

tool_run() {
  SK_ENV_ARGS="SYFT_CHECK_FOR_APP_UPDATE=false"
  export SK_ENV_ARGS

  if sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
       scan dir:/src -q \
         -o "cyclonedx-json=/out/sbom.cdx.json" \
         -o "spdx-json=/out/sbom.spdx.json"; then
    return 0
  fi
  docker rm -f "$SK_CN" >/dev/null 2>&1
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    dir:/src -q \
      -o "cyclonedx-json=/out/sbom.cdx.json" \
      -o "spdx-json=/out/sbom.spdx.json"
}
