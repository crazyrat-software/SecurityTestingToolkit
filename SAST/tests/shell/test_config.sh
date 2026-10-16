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
extra="$(ls "$SK_ROOT/config" | grep -v -e '^sastkit.conf$' -e '^images.lock$' || true)"
assert_eq "" "$extra" "config/ holds nothing but sastkit.conf (and the generated images.lock)"

# Every SK_ setting the code reads with a default has to be documented, with its
# value, in the one file — otherwise it is a hidden knob.
for key in SK_REPORTS_DIR SK_TIMESTAMP_FORMAT SK_REPORT_SEVERITIES SK_REPORT_FULL \
           SK_REPORT_CONTEXT_LINES SK_REPORT_MAX_SNIPPET_LINES SK_REPORT_REDACT_SECRETS \
           SK_SEMGREP_RULES SK_TRIVY_SCANNERS SK_TRUFFLEHOG_VERIFY SK_PIDS_LIMIT; do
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

finish
