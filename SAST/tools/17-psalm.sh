#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Psalm — PHP taint analysis. Follows user input ($_GET, $_POST, ...) through the
# program to SQL, HTML, shell, file, include and SSRF sinks, which is dataflow the
# pattern-based tools only approximate. Only the security (taint) findings are
# kept; Psalm's type-checking notes are not this toolkit's business.
#
# Limit: without the project's vendor/ directory Psalm cannot see into third-party
# code, so a flow that passes through a library it has no stubs for may be missed.
# By default the scan never installs dependencies: containers here have no network.
# With SK_PSALM_INSTALL=1 they are installed first, with Composer, into a scratch
# copy of the repository (never the repository itself), and Psalm then runs on the
# copy with no network. Without that, a framework project (Laravel, Symfony) is
# nearly invisible to Psalm: it cannot tell that $request->input() is user input.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="psalm"
tool_name="Psalm"
tool_category="sast"
tool_image="$IMG_PSALM"
tool_langs="php"
tool_net=0
tool_precision=65
tool_desc="PHP taint analysis (SQL, XSS, shell, file, SSRF)"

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

  # Opt in: install the project's dependencies into a scratch copy under /out, in a
  # container of its own (network on, no Composer scripts or plugins run), then
  # point the Psalm container at that copy instead of the repository. A failure is
  # not fatal: Psalm runs on the repository as before, with a note in the log.
  local src="$SK_REPO" scratch="$SK_RAW/.psalm-src" rc=0
  local -a mounts=()
  if [ "${SK_PSALM_INSTALL:-0}" = "1" ]; then
    if [ -n "${SK_PSALM_COMPOSER_AUTH:-}" ] && [ -f "$SK_PSALM_COMPOSER_AUTH" ]; then
      case "$SK_PSALM_COMPOSER_AUTH" in
        *[[:space:]]*) echo "SK_PSALM_COMPOSER_AUTH has a space in its path; not mounted" ;;
        *) mounts+=("$SK_PSALM_COMPOSER_AUTH:/composer-auth.json:ro") ;;
      esac
    fi
    SK_ENTRYPOINT=psalm-prepare SK_RUN_USER="$(id -u):$(id -g)" \
      SK_EXTRA_MOUNTS="${mounts[*]:-}" \
      sk_docker_run "$SK_CN-prepare" 1 "" "" "$tool_image" || rc=$?
    if [ "$rc" -eq 0 ]; then
      src="$scratch"
    else
      echo "Psalm: dependencies not installed (exit $rc); scanning the repository as it is"
    fi
  fi

  # Psalm takes its file list from a config file. Generate it on the host, into
  # /out (the only writable mount), naming every PHP file the excludes leave in
  # scope; it is the same scope the other tools see. Names are XML-escaped.
  local list="$SK_RAW/.psalm-files.txt" cfg="$SK_RAW/.psalm.xml"
  (cd "$SK_REPO" && find . ${prune[@]+\( "${prune[@]}" \) -prune -o} -type f \
      \( -name '*.php' -o -name '*.phtml' -o -name '*.inc' \) \
      -print 2>/dev/null | head -50000) | sed 's#^\./#/src/#' > "$list"
  if [ ! -s "$list" ]; then
    echo "no PHP files in the repository"
    return 78
  fi
  {
    printf '<?xml version="1.0"?>\n'
    printf '<psalm errorLevel="8" resolveFromConfigFile="false" findUnusedCode="false"'
    printf ' findUnusedBaselineEntry="false" findUnusedVariablesAndParams="false"'
    # Psalm enables its Laravel, Symfony, PHPUnit... plugins whenever composer.json
    # requires the framework, and they crash without the installed vendor/ tree.
    printf ' loadLibraryPlugins="false"'
    printf '>\n'
    printf '  <projectFiles>\n'
    sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g' \
        -e 's#^\(.*\)$#    <file name="\1"/>#' "$list"
    printf '  </projectFiles>\n'
    # With the framework installed, teach Psalm Laravel's sources and sinks.
    [ "$src" = "$scratch" ] && printf '  <plugins><plugin filename="/opt/psalm/laravel-taint.php"/></plugins>\n'
    printf '</psalm>\n'
  } > "$cfg"

  # -c names the generated config, which is outside /src, so Psalm cannot infer the
  # project root from it and refuses to start: --root=/src says where it is.
  # --no-cache keeps Psalm
  # from writing a cache anywhere but /tmp; --taint-analysis is the whole point.
  # Psalm exits 2 when it found issues, which is not a failure here.
  local prc=0
  SK_REPO="$src" sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    --root=/src -c /out/.psalm.xml \
    --taint-analysis --no-cache --no-progress --no-suggestions \
    --threads="${SK_PSALM_THREADS:-1}" \
    --report=/out/psalm.sarif || prc=$?
  # The scratch copy holds the whole dependency tree; it is not a result.
  rm -rf "$scratch"
  return "$prc"
}
