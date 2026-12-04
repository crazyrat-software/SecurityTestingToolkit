#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# sastkit — repository stack detection.
#
# Runs on the host and only reads file *names* (plus a handful of one-line
# greps in manifests). Nothing is mounted anywhere; this exists so we can skip
# tools that have nothing to look at, which is most of the wall-clock saving on
# a typical repository.
#
# Sets SK_LANGS to a space-delimited list drawn from:
#   python javascript typescript go ruby rails java php csharp rust
#   shell terraform kubernetes docker cloudformation secrets-any

sk_detect_stack() {
  local repo="$1"
  local langs="" prune find_out

  # Build the prune expression from SK_EXCLUDES so detection agrees with the
  # scope the tools actually see.
  local d
  prune=""
  for d in $SK_EXCLUDES; do
    prune="$prune -name $d -o"
  done
  prune="${prune% -o}"

  # One filesystem walk, capped, reused for every marker test below.
  if [ -n "$prune" ]; then
    # shellcheck disable=SC2086
    find_out="$(cd "$repo" && find . \( $prune \) -prune -o -type f -print 2>/dev/null | head -200000)"
  else
    find_out="$(cd "$repo" && find . -type f -print 2>/dev/null | head -200000)"
  fi

  _has() { printf '%s\n' "$find_out" | grep -qE "$1"; }
  _add() { case " $langs " in *" $1 "*) ;; *) langs="$langs $1" ;; esac; }

  _has '\.py$'                          && _add python
  _has '/(requirements[^/]*\.txt|Pipfile|pyproject\.toml|setup\.py)$' && _add python

  _has '\.(js|jsx|mjs|cjs)$'            && _add javascript
  _has '/package\.json$'                && _add javascript
  _has '\.(ts|tsx)$'                    && _add typescript

  _has '\.go$'                          && _add go
  _has '/go\.mod$'                      && _add go

  _has '\.rb$'                          && _add ruby
  _has '/Gemfile$'                      && _add ruby

  _has '\.(java|kt|kts|scala|groovy)$'  && _add java
  _has '/(pom\.xml|build\.gradle(\.kts)?)$' && _add java

  _has '\.php$'                         && _add php
  _has '/composer\.json$'               && _add php

  _has '\.(cs|csproj|sln|vb)$'          && _add csharp
  _has '\.rs$'                          && _add rust
  _has '/Cargo\.toml$'                  && _add rust

  _has '\.(sh|bash|ksh)$'               && _add shell

  _has '\.tf$'                          && _add terraform
  _has '\.tf\.json$'                    && _add terraform

  _has '/(Dockerfile|Containerfile)([^/]*)$' && _add docker
  _has '/docker-compose[^/]*\.ya?ml$'   && _add docker

  # Kubernetes needs content, not just a .yaml extension.
  if [ -n "$(cd "$repo" && grep -rlE '^apiVersion:' --include='*.yaml' --include='*.yml' . 2>/dev/null | head -1)" ]; then
    _add kubernetes
  fi

  if [ -n "$(cd "$repo" && grep -rlE 'AWSTemplateFormatVersion|Transform:[[:space:]]*AWS::Serverless' \
        --include='*.yaml' --include='*.yml' --include='*.json' . 2>/dev/null | head -1)" ]; then
    _add cloudformation
  fi

  # Rails, specifically — Brakeman is useless without it and noisy when forced.
  if [ -f "$repo/config/routes.rb" ] || \
     { [ -f "$repo/Gemfile" ] && grep -qE "^[[:space:]]*gem[[:space:]]+['\"]rails['\"]" "$repo/Gemfile" 2>/dev/null; }; then
    _add rails
  fi

  unset -f _has _add
  SK_LANGS="$(printf '%s' "${langs# }")"
  export SK_LANGS
}

# Lockfile / manifest presence, which is what the SCA tools key off.
sk_detect_manifests() {
  local repo="$1"
  SK_HAS_MANIFEST=0
  local f
  for f in package-lock.json yarn.lock pnpm-lock.yaml requirements.txt Pipfile.lock \
           poetry.lock go.sum go.mod Gemfile.lock composer.lock pom.xml Cargo.lock \
           packages.lock.json gradle.lockfile; do
    if [ -n "$(cd "$repo" && find . -name "$f" -not -path './.git/*' 2>/dev/null | head -1)" ]; then
      SK_HAS_MANIFEST=1
      break
    fi
  done
  export SK_HAS_MANIFEST
}

# Overall size and file count of a repository, for the scan header. Prints
# "<size>, <N> files" and, when SK_EXCLUDES removes some of them from what the
# tools see, "(<M> in scan scope)". Portable: du -sk and find only.
sk_repo_stats() {
  local repo="$1" kb total scoped d prune="" size
  kb="$(du -sk "$repo" 2>/dev/null | awk '{print $1}')"
  total="$(cd "$repo" && find . -type f 2>/dev/null | wc -l | tr -d ' ')"
  for d in $SK_EXCLUDES; do prune="$prune -name $d -o"; done
  prune="${prune% -o}"
  if [ -n "$prune" ]; then
    # shellcheck disable=SC2086
    scoped="$(cd "$repo" && find . \( $prune \) -prune -o -type f -print 2>/dev/null | wc -l | tr -d ' ')"
  else
    scoped="$total"
  fi
  size="$(awk -v k="${kb:-0}" 'BEGIN {
    if (k >= 1048576) printf "%.1f GB", k/1048576;
    else if (k >= 1024) printf "%.1f MB", k/1024;
    else printf "%d KB", k }')"
  if [ "$scoped" != "$total" ]; then
    printf '%s, %s files (%s in scan scope)' "$size" "$total" "$scoped"
  else
    printf '%s, %s files' "$size" "$total"
  fi
}
