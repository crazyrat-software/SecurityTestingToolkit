#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Configuration loading: per-repo config path, precedence, and parsing safety.

set -uo pipefail
TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SK_ROOT="$(cd "$TEST_DIR/../.." && pwd -P)"
export SK_ROOT
# shellcheck source=harness.sh
. "$TEST_DIR/harness.sh"
# shellcheck source=../../lib/common.sh
. "$SK_ROOT/lib/common.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sastkit-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

suite "one central config file"

assert_ok "config/sastkit.conf exists" -- test -f "$SK_ROOT/config/sastkit.conf"
assert_fails "there is no second hand-edited config file" -- test -e "$SK_ROOT/config/images.tags"
extra="$(find "$SK_ROOT/config" -maxdepth 1 -type f | grep -v -e '/sastkit.conf$' -e '/images.lock$' -e '/sensitive-data.toml$' || true)"
assert_eq "" "$extra" "config/ holds nothing but sastkit.conf, the sensitive-data rules (and the generated images.lock) as files; per-repo configs live in config/<repo>/"
assert_eq "$SK_ROOT/config/my-repo/sastkit.conf" "$(sk_repo_config_for /x/y/my-repo)" "repo config path is config/<repo-name>/sastkit.conf"
assert_eq "$SK_ROOT/config/repo-../sastkit.conf" "$(sk_repo_config_for '/x/..')" "a hostile repo name cannot escape config/"

# Every SK_ setting the code reads with a default has to be documented, with its
# value, in the one file — otherwise it is a hidden knob.
for key in SK_REPORTS_DIR SK_TIMESTAMP_FORMAT SK_REPORT_SEVERITIES SK_REPORT_FULL \
           SK_REPORT_CONTEXT_LINES SK_REPORT_MAX_SNIPPET_LINES SK_REPORT_REDACT_SECRETS \
           SK_REPORT_REVEAL_CHARS SK_SENSITIVE_RULES SK_SEMGREP_RULES SK_TRIVY_SCANNERS SK_TRUFFLEHOG_VERIFY SK_SHELLCHECK_SEVERITY SK_PIDS_LIMIT; do
  assert_ok "$key is set in config/sastkit.conf" -- grep -q "^$key=" "$SK_ROOT/config/sastkit.conf"
done

suite "config parsing: values are data, never code"

# The parser reads KEY=VALUE and never sources or evals, so a command substitution
# has to survive as a literal string rather than run.
canary="$WORK/canary"
assert_eq '$(touch '"$canary"')' \
  "$( printf 'SK_EXCLUDES=$(touch %s)\n' "$canary" > "$WORK/t.conf"; sk_source_config "$WORK/t.conf"; printf '%s' "$SK_EXCLUDES" )" \
  "command substitution is kept as a literal string"
assert_fails "the substitution did not execute" -- test -e "$canary"

# A bare command line is not KEY=VALUE and must be ignored outright.
( printf 'touch %s/canary2\n' "$WORK" > "$WORK/repo/.sastkit.conf"
  sk_source_config "$WORK/repo/.sastkit.conf" >/dev/null 2>&1 )
assert_fails "a bare command line in a config file does not run" -- test -e "$WORK/canary2"

suite "config precedence"

# Environment beats every file, including the per-repo one.
out="$( SK_FAIL_ON=critical bash -c '
  SK_ROOT="'"$SK_ROOT"'"
  . "$SK_ROOT/lib/common.sh"
  sk_capture_env_overrides
  mkdir -p "'"$WORK"'/repo2-test"
  mkdir -p "$SK_ROOT/config/repo2-test"
  trap "rm -rf \"$SK_ROOT/config/repo2-test\"" EXIT
  printf "SK_FAIL_ON=none\n" > "$SK_ROOT/config/repo2-test/sastkit.conf"
  sk_load_config "'"$WORK"'/repo2-test" 2>/dev/null
  printf "%s" "$SK_FAIL_ON"
  sk_cleanup_env_overrides' )"
assert_eq "critical" "$out" "the environment outranks a repo config"

suite "claude (review tool, triage): preflight, credentials and mounts"

# Run the preflight in a subshell with a controlled environment.
preflight() {
  ( unset CLAUDE_CODE_OAUTH_TOKEN ANTHROPIC_API_KEY AWS_REGION AWS_ACCESS_KEY_ID \
          AWS_SECRET_ACCESS_KEY AWS_BEARER_TOKEN_BEDROCK
    eval "$1"
    sk_claude_preflight >/dev/null 2>&1; echo $? )
}
assert_eq "1" "$(preflight 'SK_CLAUDE_BACKEND=subscription')" \
  "subscription without CLAUDE_CODE_OAUTH_TOKEN is refused"
assert_eq "0" "$(preflight 'SK_CLAUDE_BACKEND=subscription; export CLAUDE_CODE_OAUTH_TOKEN=t')" \
  "subscription with the token passes"
assert_eq "1" "$(preflight 'SK_CLAUDE_BACKEND=api')" "api without a key is refused"
assert_eq "0" "$(preflight 'SK_CLAUDE_BACKEND=api; export ANTHROPIC_API_KEY=k')" "api with a key passes"
assert_eq "1" "$(preflight 'SK_CLAUDE_BACKEND=bedrock; export AWS_REGION=eu-west-1')" \
  "bedrock with a region but no credentials is refused"
assert_eq "0" "$(preflight 'SK_CLAUDE_BACKEND=bedrock; export AWS_REGION=eu-west-1 AWS_BEARER_TOKEN_BEDROCK=b')" \
  "bedrock with a bearer token passes"
assert_eq "1" "$(preflight 'SK_CLAUDE_BACKEND=vertex; export ANTHROPIC_VERTEX_PROJECT_ID=p CLOUD_ML_REGION=r GOOGLE_APPLICATION_CREDENTIALS=/nonexistent')" \
  "vertex with a missing key file is refused"
assert_eq "1" "$(preflight 'SK_CLAUDE_BACKEND=nonsense')" "an unknown backend is refused"
assert_eq "1" "$(preflight 'SK_CLAUDE_BACKEND=api; export ANTHROPIC_API_KEY=k; SK_OFFLINE=1')" \
  "triage under --offline is refused (it needs the network)"

# The secret is passed by name. If it were ever interpolated into the command
# line, it would show in `ps` and `docker inspect`.
body="$(sed -n '/^sk_claude_run()/,/^}/p' "$SK_ROOT/lib/common.sh")"
assert_ok "the container gets credentials by name (-e NAME), never by value" -- \
  grep -q 'args+=(-e "\$kv")' <<<"$body"
assert_fails "no credential variable is interpolated into the docker command" -- \
  grep -E 'OAUTH_TOKEN=|API_KEY=|SECRET_ACCESS_KEY=|BEARER_TOKEN' <<<"$body"
assert_ok "the container is read-only and unprivileged" -- \
  bash -c 'grep -q -- "--read-only" <<<"$1" && grep -q -- "--cap-drop ALL" <<<"$1"' _ "$body"
assert_fails "no container gets the whole run directory (raw/ stays out of reach)" -- \
  grep -E -- '-v "\$run:' <<<"$body"

# The two roles see different things. Review: the repository, read-only.
# Triage: report-full.html, read-only, and nothing of the repository.
review_part="$(sed -n '/if \[ "\$mode" = "review" \]; then/,/^  else/p' <<<"$body")"
triage_part="$(sed -n '/^  else/,/^  fi/p' <<<"$body")"
assert_ok "review mounts the repository read-only" -- grep -q ':/src:ro' <<<"$review_part"
assert_fails "triage never mounts the repository" -- grep -q '/src' <<<"$triage_part"
assert_ok "triage mounts report-full.html read-only" -- \
  grep -q 'report-full.html:/in/report-full.html:ro' <<<"$triage_part"
assert_fails "triage never mounts findings/ or raw/" -- \
  grep -E 'run/findings|run/raw|\$run:' <<<"$triage_part"

suite "concurrent scans and Docker's memory"

# A stand-in for docker: two other scans (one with two tools running) and ours.
docker() {
  case "$1" in
    ps)   printf 'sastkit-17640000001234-semgrep\nsastkit-17640000001234-bearer\nsastkit-17640000005678-trivy\nsastkit-1764000000999-semgrep\n' ;;
    info) printf '8307941376\n' ;;
  esac
}
SK_RUN_ID=1764000000999
assert_eq "17640000001234
17640000005678" "$(sk_other_scans_running)" "other scans are listed once each, and this scan is left out"
SK_RUN_ID=17640000001234
assert_eq "17640000005678
1764000000999" "$(sk_other_scans_running)" "whichever scan asks, it never lists itself"
assert_eq "7.7" "$(sk_docker_mem_gb)" "Docker's memory is reported in GB"
docker() { return 1; }
assert_eq "" "$(sk_docker_mem_gb)" "an unreadable docker gives an empty answer, not a wrong one"
assert_eq "" "$(sk_other_scans_running)" "and no scans"
unset -f docker

finish
