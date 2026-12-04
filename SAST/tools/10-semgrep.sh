#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Semgrep — multi-language pattern/dataflow SAST. The broadest single source of
# findings in the kit, so its results are the spine the others corroborate.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="semgrep"
tool_name="Semgrep"
tool_category="sast"
tool_image="$IMG_SEMGREP"
tool_langs="any"
tool_net=1
tool_precision=75
tool_desc="Multi-language static analysis (OWASP Top 10, CWE, secrets, language rulesets)"

# semgrep.json is written beside the SARIF only for its severities. SARIF folds
# Semgrep's four levels (critical/error/warning/info) into error/warning/note, so
# a rule the Platform shows as Critical reads as High in the SARIF. The JSON keeps
# the rule's own severity, which is the one the Platform displays; the aggregator
# reads it from there (see apply_semgrep_platform_severity).
tool_run() {
  local cache; cache="$(sk_cache_volume semgrep)"
  SK_ENV_ARGS="SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0"
  # Org policies: with SEMGREP_APP_TOKEN set on the host, run `semgrep ci`, which
  # pulls the org's rules from the Semgrep AppSec Platform. The token is passed
  # by name only, so Docker inherits the value; it never appears in the command
  # line, `docker inspect` output or the --debug log. It comes from the operator's
  # environment, never from a repo config.
  local use_ci=0
  if [ -n "${SEMGREP_APP_TOKEN:-}" ]; then
    if [ "${SK_OFFLINE:-0}" = "1" ]; then
      warn "semgrep: SEMGREP_APP_TOKEN is set but --offline is on; org policies need the network, using baked-in rules"
    else
      use_ci=1
      SK_ENV_ARGS="$SK_ENV_ARGS SEMGREP_APP_TOKEN"
    fi
  fi
  export SK_ENV_ARGS

  # Rule packs come from config/sastkit.conf: SK_SEMGREP_RULES always, plus the
  # `language:pack` pairs of SK_SEMGREP_LANG_RULES for each detected language.
  local -a rules
  local r pair
  for r in $SK_SEMGREP_RULES; do rules+=(--config="$r"); done
  for pair in $SK_SEMGREP_LANG_RULES; do
    case " $SK_LANGS " in *" ${pair%%:*} "*) rules+=(--config="${pair#*:}") ;; esac
  done

  # Offline: the registry is unreachable, fall back to the rules baked into the
  # image rather than failing the tool outright.
  if [ "${SK_OFFLINE:-0}" = "1" ]; then
    rules=(--config=r/all)
  fi

  # Exclusions are built ONCE, here, and are identical for `semgrep scan` (OSS
  # rules) and `semgrep ci` (org policies, with or without the Pro engine), so
  # using the API token or SK_SEMGREP_PRO never changes what is scanned:
  #   always            SK_EXCLUDES + <repo>/.sastkitignore            -> --exclude
  #   SCAN_ALL=0        + <repo>/.semgrepignore                        -> --exclude
  #                     + .gitignore left to semgrep
  #   SCAN_ALL=1        no .semgrepignore, no .gitignore (--no-git-ignore)
  # Semgrep's own .semgrepignore handling is always switched off and replaced by
  # the --exclude translation above, because engines differ in whether they apply
  # it (`semgrep ci` with Pro does not). The price: `!` negations, `:include` and
  # nested .semgrepignore files are not honoured, in either mode.
  local -a excl ignore_args
  local d
  for d in $SK_EXCLUDES; do excl+=(--exclude="$d"); done
  while IFS= read -r d; do excl+=(--exclude="$d"); done < <(sk_ignore_patterns)
  # Semgrep >= 1.1xx dropped --x-ignore-semgrepignore-files; pointing the ignore
  # filename at one that never exists switches .semgrepignore handling off.
  ignore_args=(--x-semgrepignore-filename=.sastkit-semgrepignore-disabled)
  if [ "${SK_SEMGREP_SCAN_ALL:-1}" = "1" ]; then
    ignore_args+=(--no-git-ignore)
  else
    while IFS= read -r d; do excl+=(--exclude="$d"); done < <(sk_ignore_patterns "$SK_REPO/.semgrepignore")
  fi

  if [ "$use_ci" = "1" ]; then
    # /src is read-only and owned by another user; git refuses it without the
    # safe.directory setting (HOME=/tmp, so it lands in the container's tmpfs).
    # --dry-run: apply the org policy but do not upload findings to the platform
    # (set SK_SEMGREP_UPLOAD=1 to upload).
    local -a ci_extra=(--dry-run)
    if [ "${SK_SEMGREP_UPLOAD:-0}" = "1" ]; then
      ci_extra=()
      # Name the project. Left to itself `semgrep ci` files the scan under
      # "local_scan/<dir>" (here always local_scan/src, the container mount
      # point). Use the name of the local folder that was scanned, which is
      # the clone's name and so the repository's, as the report folder does;
      # SK_SEMGREP_REPO_PREFIX is put in front (e.g. "sastkit"
      # - a slash is added if missing), matching the
      # owner/repo names projects already have; SK_SEMGREP_REPO_NAME, when set,
      # replaces the whole name and is used as given.
      local rname="${SK_SEMGREP_REPO_NAME:-}" rurl rbranch rcommit
      rurl="$(git -C "$SK_REPO" config --get remote.origin.url 2>/dev/null || true)"
      if [ -z "$rname" ]; then
        rname="$(basename "$SK_REPO")"
        if [ -n "${SK_SEMGREP_REPO_PREFIX:-}" ]; then
          rname="${SK_SEMGREP_REPO_PREFIX%/}/$rname"
        fi
      fi
      rname="$(printf '%s' "$rname" | tr -c 'A-Za-z0-9._/-' '-')"
      SK_ENV_ARGS="$SK_ENV_ARGS SEMGREP_REPO_NAME=$rname"
      rbranch="$(git -C "$SK_REPO" rev-parse --abbrev-ref HEAD 2>/dev/null | tr -c 'A-Za-z0-9._/-' '-' || true)"
      case "$rbranch" in ""|HEAD) : ;; *) SK_ENV_ARGS="$SK_ENV_ARGS SEMGREP_BRANCH=$rbranch" ;; esac
      rcommit="$(git -C "$SK_REPO" rev-parse HEAD 2>/dev/null || true)"
      [ -z "$rcommit" ] || SK_ENV_ARGS="$SK_ENV_ARGS SEMGREP_COMMIT=$rcommit"
      [ -z "$rurl" ] || SK_ENV_ARGS="$SK_ENV_ARGS SEMGREP_REPO_URL=$(printf '%s' "$rurl" | sed -E 's#//[^@/]*@#//#')"
      export SK_ENV_ARGS
    fi
    # Supply chain (93k rules) and secrets via the Pro engine need several GB and
    # get OOM-killed on small hosts. Dependencies are covered by osv/grype/trivy
    # and secrets by gitleaks/trufflehog, so run only the org's code rules.
    [ "${SK_SEMGREP_PRO:-0}" = "1" ] || ci_extra+=(--code --oss-only)
    # `semgrep ci` insists on a git work tree. When the target is not one (e.g. the
    # bundled selftest sample), scan a throwaway copy in the container's tmpfs
    # that is committed once, so the read-only /src mount is never touched.
    sk_docker_run "$SK_CN" "$tool_net" "$cache" /tmp/cache/semgrep "$tool_image" \
      sh -c 'git config --global --add safe.directory /src
        if git -C /src rev-parse --is-inside-work-tree >/dev/null 2>&1; then
          cd /src
        else
          mkdir /tmp/work && cp -a /src/. /tmp/work/ && cd /tmp/work &&
          git init -q && git add -A >/dev/null 2>&1 &&
          git -c user.email=sastkit@localhost -c user.name=sastkit commit -q -m scan --allow-empty || exit 1
        fi
        exec semgrep ci "$@"' sh \
        "${excl[@]}" "${ignore_args[@]}" "${ci_extra[@]}" \
        --sarif --output=/out/semgrep.sarif --json-output=/out/semgrep.json \
        --metrics=off --disable-version-check \
        --timeout 120 --max-target-bytes 2000000 \
        --jobs "${SK_SEMGREP_JOBS:-1}" --max-memory "${SK_SEMGREP_MAX_MEMORY:-2500}" \
        --no-suppress-errors
    return
  fi

  sk_docker_run "$SK_CN" "$tool_net" "$cache" /tmp/cache/semgrep "$tool_image" \
    semgrep scan \
      "${rules[@]}" "${excl[@]}" \
      --sarif --output=/out/semgrep.sarif --json-output=/out/semgrep.json \
      --metrics=off --disable-version-check \
      --timeout 120 --max-target-bytes 2000000 \
      --jobs "${SK_SEMGREP_JOBS:-1}" --max-memory "${SK_SEMGREP_MAX_MEMORY:-2500}" \
      "${ignore_args[@]}" \
      /src
}
