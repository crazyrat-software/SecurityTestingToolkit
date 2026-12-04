#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Grype — Anchore's vulnerability matcher. Second independent advisory source;
# where Grype and Trivy disagree on a package the report flags it rather than
# silently picking one.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="grype"
tool_name="Grype"
tool_category="sca"
tool_image="$IMG_GRYPE"
tool_langs="any"
tool_net=1
tool_precision=85
tool_desc="Dependency vulnerability matching (Anchore feed)"

tool_run() {
  local cache; cache="$(sk_cache_volume grype)"
  SK_ENV_ARGS="GRYPE_DB_CACHE_DIR=/cache GRYPE_CHECK_FOR_APP_UPDATE=false"
  [ "${SK_OFFLINE:-0}" = "1" ] && SK_ENV_ARGS="$SK_ENV_ARGS GRYPE_DB_AUTO_UPDATE=false"
  export SK_ENV_ARGS

  # The glob patterns are for Grype to interpret inside the container against
  # /src. Held in an array so the host shell neither word-splits nor — the part
  # that actually bites — expands `**` against sastkit's own working directory.
  local -a excl
  local d
  for d in $SK_EXCLUDES; do excl+=(--exclude "./$d/**"); done
  # .sastkitignore: "dir/" excludes the directory's contents, anything else the
  # path or glob itself. A bare name matches at any depth.
  while IFS= read -r d; do
    case "$d" in
      */) d="${d%/}"; case "$d" in */*) excl+=(--exclude "./$d/**") ;; *) excl+=(--exclude "**/$d/**") ;; esac ;;
      */*) excl+=(--exclude "./$d" --exclude "./$d/**") ;;
      *) excl+=(--exclude "**/$d" --exclude "**/$d/**") ;;
    esac
  done < <(sk_ignore_patterns)

  sk_docker_run "$SK_CN" "$tool_net" "$cache" /cache "$tool_image" \
    dir:/src -o json --file /out/grype.json -q "${excl[@]+"${excl[@]}"}"
}
