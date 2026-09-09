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

  sk_docker_run "$SK_CN" "$tool_net" "$cache" /tmp/cache/semgrep "$tool_image" \
    semgrep scan \
      "${rules[@]}" "${excl[@]}" \
      --sarif --output=/out/semgrep.sarif \
      --metrics=off --disable-version-check \
      --timeout 120 --max-target-bytes 2000000 \
      --no-git-ignore \
      /src
}
