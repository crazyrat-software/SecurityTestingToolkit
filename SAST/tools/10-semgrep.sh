#!/usr/bin/env bash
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

tool_run() {
  local cache; cache="$(sk_cache_volume semgrep)"
  SK_ENV_ARGS="SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0"
  # Org policies: with SEMGREP_APP_TOKEN set on the host, run `semgrep ci`, which
  # pulls the org's rules from the Semgrep AppSec Platform. The token is passed
  # by name only, so Docker inherits the value; it never appears in the command
  # line, `docker inspect` output or the --debug log. It comes from the operator's
  # environment and is not in SK_CONFIG_ALLOW_FROM_REPO.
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

  local -a rules
  rules=(--config=p/default --config=p/security-audit --config=p/owasp-top-ten --config=p/secrets)
  case " $SK_LANGS " in *" python "*)     rules+=(--config=p/python) ;; esac
  case " $SK_LANGS " in *" javascript "*) rules+=(--config=p/javascript) ;; esac
  case " $SK_LANGS " in *" typescript "*) rules+=(--config=p/typescript) ;; esac
  case " $SK_LANGS " in *" go "*)         rules+=(--config=p/golang) ;; esac
  case " $SK_LANGS " in *" java "*)       rules+=(--config=p/java) ;; esac
  case " $SK_LANGS " in *" ruby "*)       rules+=(--config=p/ruby) ;; esac
  case " $SK_LANGS " in *" php "*)        rules+=(--config=p/php) ;; esac
  case " $SK_LANGS " in *" csharp "*)     rules+=(--config=p/csharp) ;; esac

  # Offline: the registry is unreachable, fall back to the rules baked into the
  # image rather than failing the tool outright.
  if [ "${SK_OFFLINE:-0}" = "1" ]; then
    rules=(--config=r/all)
  fi

  local -a excl
  local d
  for d in $SK_EXCLUDES; do excl+=(--exclude="$d"); done

  if [ "$use_ci" = "1" ]; then
    # /src is read-only and owned by another user; git refuses it without the
    # safe.directory setting (HOME=/tmp, so it lands in the container's tmpfs).
    # --dry-run: apply the org policy but do not upload findings to the platform
    # (set SK_SEMGREP_UPLOAD=1 to upload).
    local -a ci_extra=(--dry-run)
    [ "${SK_SEMGREP_UPLOAD:-0}" = "1" ] && ci_extra=()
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
        "${excl[@]}" "${ci_extra[@]}" \
        --sarif --output=/out/semgrep.sarif \
        --metrics=off --disable-version-check \
        --timeout 120 --max-target-bytes 2000000 \
        --no-suppress-errors
    return
  fi

  sk_docker_run "$SK_CN" "$tool_net" "$cache" /tmp/cache/semgrep "$tool_image" \
    semgrep scan \
      "${rules[@]}" "${excl[@]}" \
      --sarif --output=/out/semgrep.sarif \
      --metrics=off --disable-version-check \
      --timeout 120 --max-target-bytes 2000000 \
      --no-git-ignore \
      /src
}
