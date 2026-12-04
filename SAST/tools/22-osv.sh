#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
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
  # .sastkitignore -> --x-exclude (v2 only; it excludes directories). Only the
  # r: (regex) form matched reliably, so every pattern goes through sk_ignore_regex.
  local -a excl=()
  local p
  while IFS= read -r p; do
    excl+=(--x-exclude "r:$(sk_ignore_regex "$p")")
  done < <(sk_ignore_patterns)

  # v2 moved scanning under `scan source`; v1 took the path directly. Try the
  # v2 form first and fall back so the kit works with either image.
  # osv-scanner exits 128 when it finds no package source (lockfile, manifest,
  # SBOM) to scan. That is "not applicable", not a failure: 78 tells the runner so.
  local rc=0
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    scan source --recursive "${excl[@]+"${excl[@]}"}" --format json --output /out/osv.json /src || rc=$?
  [ "$rc" -eq 0 ] && return 0
  if [ "$rc" -eq 128 ]; then
    echo "no package sources (lockfiles/manifests) in the repository"
    return 78
  fi
  docker rm -f "$SK_CN" >/dev/null 2>&1
  # A v2 binary also accepts the v1 form, so the excludes are kept: never fall
  # back to an unfiltered scan just because the network or the first attempt failed.
  rc=0
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    --recursive "${excl[@]+"${excl[@]}"}" --format json --output /out/osv.json /src || rc=$?
  [ "$rc" -eq 128 ] && { echo "no package sources (lockfiles/manifests) in the repository"; return 78; }
  return "$rc"
}
