#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# PMD — rule-based static analysis of Java source. Its security category is small
# (hard-coded crypto keys, fixed IVs); the rest of its value is the error-prone
# patterns (unclosed resources, swallowed exceptions) that sit next to security
# bugs. It reads source, so unlike SpotBugs it needs no build.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="pmd"
tool_name="PMD"
tool_category="sast"
tool_image="$IMG_PMD"
tool_langs="java"
tool_net=0
tool_precision=50
tool_desc="Java source analysis (security and error-prone rulesets)"

tool_run() {
  local f d
  local -a prune=()
  for d in $SK_EXCLUDES; do prune+=(-name "$d" -o); done
  # .sastkitignore -> find -prune tests. A bare name matches at any depth, a
  # pattern with a slash is relative to the repo root.
  while IFS= read -r d; do
    d="${d%/}"
    case "$d" in */*) prune+=(-path "./$d" -o) ;; *) prune+=(-name "$d" -o) ;; esac
  done < <(sk_ignore_patterns)
  [ "${#prune[@]}" -eq 0 ] || unset 'prune[${#prune[@]}-1]'

  # The file list is resolved on the host and handed over through /out, the only
  # writable mount, so the excludes apply exactly as they do for every other tool.
  # (PMD reads Java; a Kotlin- or Scala-only repository has nothing for it.)
  local list="$SK_RAW/.pmd-files.txt"
  (cd "$SK_REPO" && find . ${prune[@]+\( "${prune[@]}" \) -prune -o} -type f -name '*.java' \
      -print 2>/dev/null | head -50000) | sed 's#^\./#/src/#' > "$list"
  if [ ! -s "$list" ]; then
    echo "no .java files in the repository"
    return 78
  fi

  # SK_PMD_RULESETS is a space-separated list of PMD ruleset references; PMD wants
  # them comma-separated. --no-cache: the cache would be written next to the
  # sources otherwise. The rules ship inside the image, so no network is needed.
  local rulesets="${SK_PMD_RULESETS:-category/java/security.xml category/java/errorprone.xml}"
  rulesets="$(printf '%s' "$rulesets" | tr -s ' ' ',')"

  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    check --file-list /out/.pmd-files.txt \
      -R "$rulesets" \
      -f sarif -r /out/pmd.sarif \
      --no-cache --no-progress
}
