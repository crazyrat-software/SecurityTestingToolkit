#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# gosec — Go-specific rules driven by the real type checker, so it resolves
# things a pattern matcher cannot (e.g. which io.Writer a tainted value reaches).
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="gosec"
tool_name="gosec"
tool_category="sast"
tool_image="$IMG_GOSEC"
tool_langs="go"
tool_net=1   # go/packages may need to resolve modules from the proxy
tool_precision=65
tool_desc="Go security analyzer"

tool_run() {
  # No Go source means nothing to analyse; gosec would exit 1 with no output.
  # 78 tells the runner this is "not applicable", not a failure.
  if [ -z "$(find "$SK_REPO" \( -name .git -o -name node_modules -o -name vendor \) -prune -o -name '*.go' -print -quit 2>/dev/null)" ]; then
    echo "no Go files in the repository"
    return 78
  fi

  local cache; cache="$(sk_cache_volume gomod)"
  SK_ENV_ARGS="GOPATH=/tmp/go GOMODCACHE=/gomodcache GOFLAGS=-mod=mod GOTOOLCHAIN=local"
  export SK_ENV_ARGS

  local excl=""
  local d
  for d in $SK_EXCLUDES; do excl="$excl -exclude-dir=$d"; done
  # .sastkitignore: gosec has no file-level exclude, but -exclude-rules takes
  # "path-regex:rules" pairs where * means every rule, and works for dirs and files.
  local rules="" re
  while IFS= read -r d; do
    re="$(sk_ignore_regex "$d")"
    rules="${rules:+$rules;}$re:*"
  done < <(sk_ignore_patterns)

  # The vendor image's entrypoint is a wrapper written for GitHub Actions that
  # re-splits its arguments through the shell; call the binary directly.
  SK_ENTRYPOINT=/bin/gosec
  export SK_ENTRYPOINT

  # gosec cannot write next to a read-only source tree, so everything goes to /out.
  # shellcheck disable=SC2086
  sk_docker_run "$SK_CN" "$tool_net" "$cache" /gomodcache "$tool_image" \
    -fmt sarif -out /out/gosec.sarif -no-fail -quiet $excl ${rules:+"-exclude-rules=$rules"} ./...
}
