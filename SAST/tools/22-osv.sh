#!/usr/bin/env bash
# OSV-Scanner — queries OSV.dev, which aggregates upstream ecosystem advisories
# (GHSA, PyPA, RustSec, Go vulndb). Third independent source, and usually the
# fastest to carry a new advisory.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="osv"
tool_name="OSV-Scanner"
tool_category="sca"
tool_image="$IMG_OSV"
tool_langs="any"
tool_net=1
tool_precision=90
tool_desc="Lockfile vulnerability scanning against the OSV.dev database"

tool_run() {
  # v2 moved scanning under `scan source`; v1 took the path directly. Try the
  # v2 form first and fall back so the kit works with either image.
  if sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
       scan source --recursive --format json --output /out/osv.json /src; then
    return 0
  fi
  docker rm -f "$SK_CN" >/dev/null 2>&1
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    --recursive --format json --output /out/osv.json /src
}
