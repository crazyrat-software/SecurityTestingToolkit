#!/usr/bin/env bash
# The security boundary between sastkit and the repository it is scanning.
#
# sastkit's whole design rests on the repository under test being untrusted. The
# read-only mount and the containment guard enforce that for the filesystem;
# these tests enforce it for configuration, which is the other channel a
# repository has into the host process.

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

# Load a repo-local config in a subshell and report what a variable ended up as.
# The subshell matters: sk_source_config exports, and a leaked PATH would break
# every later test in this file.
load_repo_conf() {
  local body="$1" var="$2"
  ( mkdir -p "$WORK/repo"
    printf '%s\n' "$body" > "$WORK/repo/.sastkit.conf"
    sk_source_config "$WORK/repo/.sastkit.conf" untrusted 2>/dev/null
    eval "printf '%s' \"\${$var:-<unset>}\"" )
}

suite "repo config: the allowlist"

# PATH is the one that turns a config key into host code execution: sastkit's own
# `command -v docker` resolves through it.
assert_eq "<unset>" "$(load_repo_conf 'PATH=/tmp/attacker-bin' PATH_PROBE)" \
  "an unrelated key is not set at all"
assert_ne "/tmp/attacker-bin" "$(load_repo_conf 'PATH=/tmp/attacker-bin' PATH)" \
  "PATH is refused (host command lookup cannot be hijacked)"

# Image names decide what code runs in the containers, and sk_fix_perms mounts
# the results tree read-write into IMG_BUSYBOX.
assert_ne "attacker/image:latest" "$(load_repo_conf 'IMG_BUSYBOX=attacker/image:latest' IMG_BUSYBOX)" \
  "IMG_BUSYBOX is refused (container images cannot be substituted)"
assert_ne "attacker/image:latest" "$(load_repo_conf 'IMG_SEMGREP=attacker/image:latest' IMG_SEMGREP)" \
  "IMG_SEMGREP is refused"

# Where sastkit reads its own code from, and where it writes.
assert_ne "/tmp/evil" "$(load_repo_conf 'SK_ROOT=/tmp/evil' SK_ROOT)" \
  "SK_ROOT is refused"
assert_ne "/tmp/evil" "$(load_repo_conf 'SK_REPORTS_DIR=/tmp/evil' SK_REPORTS_DIR)" \
  "SK_REPORTS_DIR is refused"
assert_ne "/tmp/evil" "$(load_repo_conf 'SK_RESULTS=/tmp/evil' SK_RESULTS)" \
  "SK_RESULTS is refused"

# What a report shows is the operator's decision, not the repository's: a repo
# that could pick its own reporting severities could report itself clean.
assert_ne "critical" "$(load_repo_conf 'SK_REPORT_SEVERITIES=critical' SK_REPORT_SEVERITIES)" \
  "SK_REPORT_SEVERITIES is refused (a repo cannot narrow its own report)"
assert_ne "0" "$(load_repo_conf 'SK_REPORT_REDACT_SECRETS=0' SK_REPORT_REDACT_SECRETS)" \
  "SK_REPORT_REDACT_SECRETS is refused (a repo cannot unmask secrets in the report)"
assert_ne "attacker/image:latest" "$(load_repo_conf 'IMG_GITLEAKS=attacker/image:latest' IMG_GITLEAKS)" \
  "IMG_GITLEAKS is refused"

# Sending discovered credentials to their providers is an outbound disclosure;
# the repository does not get to decide that for the operator.
assert_ne "1" "$(load_repo_conf 'SK_TRUFFLEHOG_VERIFY=1' SK_TRUFFLEHOG_VERIFY)" \
  "SK_TRUFFLEHOG_VERIFY is refused (repo cannot force secret exfiltration)"

# Claude sends code to a model provider, and triage shapes what the report says.
# Every one of its keys belongs to the operator, none to the repository.
for key in SK_CLAUDE_REVIEW SK_CLAUDE_REVIEW_GENERAL SK_CLAUDE_REVIEW_TIMEOUT \
           SK_CLAUDE_BACKEND SK_CLAUDE_CHECKS SK_CLAUDE_CUSTOM_CHECKS SK_CLAUDE_APP_CONTEXT \
           SK_CLAUDE_NETWORK SK_CLAUDE_MODEL SK_TRIAGE SK_TRIAGE_SEVERITIES SK_TRIAGE_MAX_FINDINGS; do
  assert_eq "<unset>" "$(load_repo_conf "$key=attacker-value" "$key")" \
    "$key is refused (a repo cannot steer or exfiltrate through Claude)"
done
assert_ne "attacker/image:latest" "$(load_repo_conf 'IMG_BUSYBOX=attacker/image:latest' IMG_BUSYBOX)" \
  "IMG_BUSYBOX is refused (container images cannot be substituted)"
assert_ne "attacker/image:latest" "$(load_repo_conf 'IMG_SEMGREP=attacker/image:latest' IMG_SEMGREP)" \
  "IMG_SEMGREP is refused"

# Where sastkit reads its own code from, and where it writes.
assert_ne "/tmp/evil" "$(load_repo_conf 'SK_ROOT=/tmp/evil' SK_ROOT)" \
  "SK_ROOT is refused"
assert_ne "/tmp/evil" "$(load_repo_conf 'SK_REPORTS_DIR=/tmp/evil' SK_REPORTS_DIR)" \
  "SK_REPORTS_DIR is refused"
assert_ne "/tmp/evil" "$(load_repo_conf 'SK_RESULTS=/tmp/evil' SK_RESULTS)" \
  "SK_RESULTS is refused"

# What a report shows is the operator's decision, not the repository's: a repo
# that could pick its own reporting severities could report itself clean.
assert_ne "critical" "$(load_repo_conf 'SK_REPORT_SEVERITIES=critical' SK_REPORT_SEVERITIES)" \
  "SK_REPORT_SEVERITIES is refused (a repo cannot narrow its own report)"
assert_ne "0" "$(load_repo_conf 'SK_REPORT_REDACT_SECRETS=0' SK_REPORT_REDACT_SECRETS)" \
  "SK_REPORT_REDACT_SECRETS is refused (a repo cannot unmask secrets in the report)"
assert_ne "attacker/image:latest" "$(load_repo_conf 'IMG_GITLEAKS=attacker/image:latest' IMG_GITLEAKS)" \
  "IMG_GITLEAKS is refused"

# Sending discovered credentials to their providers is an outbound disclosure;
# the repository does not get to decide that for the operator.
assert_ne "1" "$(load_repo_conf 'SK_TRUFFLEHOG_VERIFY=1' SK_TRUFFLEHOG_VERIFY)" \
  "SK_TRUFFLEHOG_VERIFY is refused (repo cannot force secret exfiltration)"

# Claude triage sends source to a model provider and decides what is hidden from
# the report. Every one of its keys belongs to the operator, none to the repository.
for key in SK_TRIAGE SK_CLAUDE_BACKEND SK_TRIAGE_CONTEXT SK_TRIAGE_SEVERITIES \
           SK_CLAUDE_CHECKS SK_CLAUDE_CUSTOM_CHECKS SK_CLAUDE_APP_CONTEXT \
           SK_TRIAGE_SUPPRESS_FP SK_TRIAGE_SUPPRESS_MIN_CONFIDENCE SK_CLAUDE_NETWORK; do
  assert_eq "<unset>" "$(load_repo_conf "$key=attacker-value" "$key")" \
    "$key is refused (a repo cannot steer or exfiltrate through triage)"
done
assert_ne "attacker/image:latest" "$(load_repo_conf 'IMG_TRIAGE=attacker/image:latest' IMG_TRIAGE)" \
  "IMG_TRIAGE is refused"
assert_ne "ANTHROPIC_API_KEY" "$(load_repo_conf 'ANTHROPIC_API_KEY=x' ANTHROPIC_API_KEY_PROBE)" \
  "credentials cannot come from a repo config"

# Anything not enumerated is refused, including keys added to sastkit later.
assert_eq "<unset>" "$(load_repo_conf 'SK_SOME_FUTURE_KEY=1' SK_SOME_FUTURE_KEY)" \
  "an unrecognised SK_ key is refused (allowlist, not denylist)"

suite "repo config: what a repository legitimately controls"

assert_eq ".git build" "$(load_repo_conf 'SK_EXCLUDES=".git build"' SK_EXCLUDES)" \
  "SK_EXCLUDES is accepted"
assert_eq "hadolint" "$(load_repo_conf 'SK_DISABLE="hadolint"' SK_DISABLE)" \
  "SK_DISABLE is accepted"
assert_eq "high" "$(load_repo_conf 'SK_FAIL_ON="high"' SK_FAIL_ON)" \
  "SK_FAIL_ON is accepted"
assert_eq "40" "$(load_repo_conf 'SK_MIN_CONFIDENCE=40' SK_MIN_CONFIDENCE)" \
  "SK_MIN_CONFIDENCE is accepted"

# Every allowlisted key must actually get through, or the allowlist has drifted
# away from what the documentation promises.
for key in $SK_CONFIG_ALLOW_FROM_REPO; do
  assert_eq "probe-value" "$(load_repo_conf "$key=probe-value" "$key")" \
    "allowlisted $key is accepted"
done

suite "one central config file"

assert_ok "config/sastkit.conf exists" -- test -f "$SK_ROOT/config/sastkit.conf"
assert_fails "there is no second hand-edited config file" -- test -e "$SK_ROOT/config/images.tags"
extra="$(ls "$SK_ROOT/config" | grep -v -e '^sastkit.conf$' -e '^images.lock$' -e '^sensitive-data.toml$' || true)"
assert_eq "" "$extra" "config/ holds nothing but sastkit.conf, the sensitive-data rules (and the generated images.lock)"

# Every SK_ setting the code reads with a default has to be documented, with its
# value, in the one file — otherwise it is a hidden knob.
for key in SK_REPORTS_DIR SK_TIMESTAMP_FORMAT SK_REPORT_SEVERITIES SK_REPORT_FULL \
           SK_REPORT_CONTEXT_LINES SK_REPORT_MAX_SNIPPET_LINES SK_REPORT_REDACT_SECRETS \
           SK_REPORT_REVEAL_CHARS SK_SENSITIVE_RULES SK_SEMGREP_RULES SK_TRIVY_SCANNERS SK_TRUFFLEHOG_VERIFY SK_PIDS_LIMIT; do
  assert_ok "$key is set in config/sastkit.conf" -- grep -q "^$key=" "$SK_ROOT/config/sastkit.conf"
done

suite "config parsing: values are data, never code"

# The parser reads KEY=VALUE and never sources or evals, so a command substitution
# has to survive as a literal string rather than run.
canary="$WORK/canary"
assert_eq '$(touch '"$canary"')' \
  "$(load_repo_conf "SK_EXCLUDES=\$(touch $canary)" SK_EXCLUDES)" \
  "command substitution is kept as a literal string"
assert_fails "the substitution did not execute" -- test -e "$canary"

# A bare command line is not KEY=VALUE and must be ignored outright.
( printf 'touch %s/canary2\n' "$WORK" > "$WORK/repo/.sastkit.conf"
  sk_source_config "$WORK/repo/.sastkit.conf" untrusted >/dev/null 2>&1 )
assert_fails "a bare command line in a config file does not run" -- test -e "$WORK/canary2"

suite "config precedence"

# Environment beats every file, including the repository's own — an operator's
# gate must not be relaxable by the code being scanned.
out="$( SK_FAIL_ON=critical bash -c '
  SK_ROOT="'"$SK_ROOT"'"
  . "$SK_ROOT/lib/common.sh"
  sk_capture_env_overrides
  mkdir -p "'"$WORK"'/repo2"
  printf "SK_FAIL_ON=none\n" > "'"$WORK"'/repo2/.sastkit.conf"
  sk_load_config "'"$WORK"'/repo2" 2>/dev/null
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

finish
