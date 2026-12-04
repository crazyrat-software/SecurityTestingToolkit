#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# The containment guard and the path handling around it.
#
# The invariant: no writable path may resolve inside the repository under test.
# It is checked before every mkdir and every mount, which is only worth anything
# if the resolution underneath it is right — including for paths that do not
# exist yet and for symlinks that point back into the repository.

set -uo pipefail
TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SK_ROOT="$(cd "$TEST_DIR/../.." && pwd -P)"
export SK_ROOT
# shellcheck source=harness.sh
. "$TEST_DIR/harness.sh"
# shellcheck source=../../lib/common.sh
. "$SK_ROOT/lib/common.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sastkit-test.XXXXXX")"
WORK="$(cd "$WORK" && pwd -P)"    # macOS /tmp is a symlink to /private/tmp
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/repo/src" "$WORK/elsewhere"

suite "sk_contains"

assert_ok    "finds a middle element"   -- sk_contains b "a b c"
assert_ok    "finds a first element"    -- sk_contains a "a b c"
assert_ok    "finds a last element"     -- sk_contains c "a b c"
assert_fails "rejects a prefix match"   -- sk_contains a "ab c"
assert_fails "rejects a substring"      -- sk_contains b "abc"
assert_fails "rejects an empty haystack" -- sk_contains a ""

suite "sk_path_within"

assert_ok    "a child is within its parent"  -- sk_path_within "$WORK/repo/src" "$WORK/repo"
assert_ok    "a path is within itself"       -- sk_path_within "$WORK/repo" "$WORK/repo"
assert_fails "a sibling is not within"       -- sk_path_within "$WORK/elsewhere" "$WORK/repo"
# The one that a naive prefix comparison gets wrong: repo-backup starts with the
# same characters as repo but is a different directory.
assert_fails "a same-prefix sibling is not within" \
  -- sk_path_within "$WORK/repo-backup" "$WORK/repo"

suite "sk_assert_outside_repo"

# die() exits, so each of these has to run in its own subshell.
assert_fails "refuses a path inside the repository" \
  -- bash -c ". '$SK_ROOT/lib/common.sh'; SK_REPO='$WORK/repo'; sk_assert_outside_repo '$WORK/repo/reports'"
assert_ok "allows a path outside the repository" \
  -- bash -c ". '$SK_ROOT/lib/common.sh'; SK_REPO='$WORK/repo'; sk_assert_outside_repo '$WORK/elsewhere'"
assert_fails "refuses the repository root itself" \
  -- bash -c ". '$SK_ROOT/lib/common.sh'; SK_REPO='$WORK/repo'; sk_assert_outside_repo '$WORK/repo'"

suite "sk_resolve_intended"

# The point of resolving before creating: the guard has to see through a symlink
# that leads back into the repository, and it has to do so for a directory that
# does not exist yet — checking after mkdir would already have written there.
ln -s "$WORK/repo" "$WORK/link-to-repo"
resolved="$(sk_resolve_intended "$WORK/link-to-repo/reports/my-api")"
assert_eq "$WORK/repo/reports/my-api" "$resolved" \
  "resolves a symlinked ancestor of a not-yet-existing path"
assert_fails "and the guard then catches it" \
  -- bash -c ". '$SK_ROOT/lib/common.sh'; SK_REPO='$WORK/repo'; sk_assert_outside_repo '$resolved'"
assert_fails "resolving created nothing on disk" -- test -e "$WORK/repo/reports"

assert_eq "$WORK/elsewhere" "$(sk_resolve_intended "$WORK/elsewhere")" \
  "an existing directory resolves to itself"
assert_eq "$WORK/elsewhere/a/b/c" "$(sk_resolve_intended "$WORK/elsewhere/a/b/c")" \
  "several missing components are re-appended in order"

suite "sk_slug"

assert_eq "my-api"      "$(sk_slug "my-api")"      "an ordinary name is unchanged"
assert_eq "my.api_v2"   "$(sk_slug "my.api_v2")"   "dots and underscores survive"
assert_eq "my-api"      "$(sk_slug "my api")"      "a space becomes a separator"
assert_eq "repo-"       "$(sk_slug "")"            "an empty name is prefixed"
assert_eq "repo-.."     "$(sk_slug "..")"          "'..' cannot climb out of the reports tree"
assert_eq "repo-."      "$(sk_slug ".")"           "'.' is prefixed"
assert_eq "a-b"         "$(sk_slug "a/b")"         "a separator cannot be smuggled in"
assert_eq "repo--etc-passwd" "$(sk_slug "/etc/passwd")" "an absolute path is neutralised"

suite "sk_reports_root"

# A relative SK_REPORTS_DIR must resolve against the installation, never the
# working directory — otherwise `sastkit scan .` writes into the repository it
# is scanning, which is the entire thing this design refuses to do.
assert_eq "$SK_ROOT/reports" \
  "$( cd "$WORK/repo" && SK_REPORTS_DIR=reports bash -c ". '$SK_ROOT/lib/common.sh'; SK_ROOT='$SK_ROOT'; sk_reports_root" )" \
  "a relative reports dir resolves against SK_ROOT, not the cwd"
assert_eq "/var/sastkit" \
  "$( SK_REPORTS_DIR=/var/sastkit/ bash -c ". '$SK_ROOT/lib/common.sh'; sk_reports_root" )" \
  "an absolute reports dir is used as given, without a trailing slash"

suite "sk_free_gb"

free="$(sk_free_gb "$WORK")"
case "$free" in
  ''|*[!0-9]*) _t_fail "reports free space as a whole number" "got: '$free'" ;;
  *)           _t_pass "reports free space as a whole number" ;;
esac

suite "sk_fingerprint"

# selftest's immutability proof is only as good as this. It has to notice a
# changed byte, and it has to work on both BSD and GNU stat.
assert_ne "" "$(sk_stat_format)" "a usable stat(1) flavour was detected"
printf 'one\n' > "$WORK/repo/src/file.txt"
before="$(sk_fingerprint "$WORK/repo")"
assert_ne "" "$before" "produces a non-empty fingerprint"
assert_eq "$before" "$(sk_fingerprint "$WORK/repo")" "is stable across calls"
printf 'two-longer\n' > "$WORK/repo/src/file.txt"
assert_ne "$before" "$(sk_fingerprint "$WORK/repo")" "notices a changed file"
chmod 600 "$WORK/repo/src/file.txt"
mid="$(sk_fingerprint "$WORK/repo")"
chmod 644 "$WORK/repo/src/file.txt"
assert_ne "$mid" "$(sk_fingerprint "$WORK/repo")" "notices a changed mode"
touch "$WORK/repo/src/new-file"
assert_ne "$mid" "$(sk_fingerprint "$WORK/repo")" "notices an added file"

suite "sk_abspath"

assert_eq "$WORK/repo" "$(sk_abspath "$WORK/repo")" "an existing directory resolves"
assert_eq "$WORK/repo" "$( cd "$WORK" && sk_abspath repo )" "a relative name resolves against the cwd"

# The one that matters. Every caller runs this inside a command substitution, so
# it must signal failure by *returning*: a die() here would exit the subshell
# only, and the caller would carry on with an empty path — which then slugged to
# `repo-` and sent `report` looking for a scan at reports/repo-.
assert_fails "a missing directory fails rather than exiting the subshell" \
  -- bash -c ". '$SK_ROOT/lib/common.sh'; sk_abspath '$WORK/no-such-dir'"
assert_eq "" "$(sk_abspath "$WORK/no-such-dir" 2>/dev/null)" "and prints no path"
assert_eq "1" \
  "$( . "$SK_ROOT/lib/common.sh"; p="$(sk_abspath "$WORK/no-such-dir" 2>/dev/null)" || echo 1 )" \
  "the failure reaches the caller through the command substitution"

suite "run directories"

assert_eq "$SK_ROOT/reports" \
  "$( bash -c ". '$SK_ROOT/lib/common.sh'; SK_ROOT='$SK_ROOT'; sk_reports_root" )" \
  "the reports root defaults to <install>/reports"
assert_eq "/r/my-api" "$(SK_REPORTS_DIR=/r sk_repo_dir_for /x/my-api)" \
  "a repository's runs live under <reports>/<repository-name>"

ts="$(SK_TIMESTAMP_FORMAT='%Y%m%dT%H%M%SZ' sk_timestamp)"
case "$ts" in
  [0-9][0-9][0-9][0-9][0-1][0-9][0-3][0-9]T[0-2][0-9][0-5][0-9][0-6][0-9]Z) _t_pass "the timestamp is a sortable UTC stamp" ;;
  *) _t_fail "the timestamp is a sortable UTC stamp" "got: $ts" ;;
esac

RD="$WORK/runs/my-api"
r1="$(sk_new_run_dir "$RD" 20260101T000000Z)"
r2="$(sk_new_run_dir "$RD" 20260101T000000Z)"
assert_eq "$RD/20260101T000000Z" "$r1" "the first run takes the bare timestamp"
assert_eq "$RD/20260101T000000Z-2" "$r2" "a second run in the same second gets a suffix, not the same directory"

mkdir -p "$r1/raw" "$r2/raw"
assert_eq "" "$(sk_latest_run "$RD")" "a directory without a manifest is not a run"
printf '{}\n' > "$r1/raw/_manifest.json"
r3="$(sk_new_run_dir "$RD" 20260102T000000Z)"; mkdir -p "$r3/raw"; printf '{}\n' > "$r3/raw/_manifest.json"
assert_eq "$r3" "$(sk_latest_run "$RD")" "the newest run is the last by timestamp"
sk_mark_latest "$r3"
assert_eq "20260102T000000Z" "$(readlink "$RD/latest")" "latest is a relative symlink to the newest run"
assert_eq "$r3" "$(sk_latest_run "$RD")" "and the symlink itself is never mistaken for a run"

suite "sk_normalise_severities"

assert_eq "critical high medium low info" "$(sk_normalise_severities all)" "all expands to every severity"
assert_eq "critical high" "$(sk_normalise_severities "Critical,HIGH")" "case and commas are normalised"
assert_eq "high" "$(sk_normalise_severities "high high")" "duplicates collapse"
assert_eq "critical high medium low info" "$(sk_normalise_severities "")" "empty means everything"
assert_fails "an unknown severity is refused" -- sk_normalise_severities "high,urgent"
assert_eq "urgent" "$(sk_normalise_severities "high,urgent")" "and named"

suite "sastkit report <target>"

# `report` takes a run directory, a repository, a bare name, or <name>/<ts>. None
# needs a real Docker: a stub that records its arguments is enough to prove which
# run the argument resolved to and what the aggregator was asked to do.
STUB="$WORK/stub-bin"
mkdir -p "$STUB"
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$*" >> "$STUB_LOG"\nexit 0\n' > "$STUB/docker"
chmod +x "$STUB/docker"
export STUB_LOG="$WORK/docker.log"

REPORTS="$WORK/reports"
OLD="$REPORTS/my-scan/20260101T000000Z"; NEW="$REPORTS/my-scan/20260202T000000Z"
mkdir -p "$OLD/raw" "$NEW/raw" "$NEW/findings"
printf '{}\n' > "$OLD/raw/_manifest.json"; printf '{}\n' > "$NEW/raw/_manifest.json"
printf '%s\n' "$WORK/repo" > "$NEW/findings/.source"

# Always run from a directory where nothing named `my-scan` sits, so a pass can
# only come from the reports tree.
sk_report() {
  : > "$STUB_LOG"
  ( cd "$WORK/elsewhere" && PATH="$STUB:$PATH" SK_REPORTS_DIR="$REPORTS" \
      "$SK_ROOT/bin/sastkit" report "$@" 2>&1 )
}

assert_contains "$(sk_report my-scan)" "rewrote the reports in $NEW" \
  "a bare scan name resolves to its newest run, from any directory"
assert_contains "$(sk_report my-scan/20260101T000000Z)" "rewrote the reports in $OLD" \
  "<name>/<timestamp> selects one specific run"
assert_contains "$(sk_report "$REPORTS/my-scan")" "rewrote the reports in $NEW" \
  "the repository's results directory means its newest run"
assert_contains "$(sk_report "$OLD")" "rewrote the reports in $OLD" \
  "a run directory is used as it is"

out="$(sk_report no-such-scan)"
assert_contains "$out" "no repository, run directory or scan named" \
  "a name that is neither a directory nor a scan is refused"
assert_not_contains "$out" "/repo-" \
  "and a failed resolution never becomes a reports/repo- path"
assert_contains "$(sk_report "$WORK/repo")" "no scan found under $REPORTS/repo" \
  "an unscanned repository is reported against its own results directory"

sk_report my-scan >/dev/null
assert_contains "$(cat "$STUB_LOG")" "$WORK/repo:/src:ro" \
  "the repository the run came from is mounted read-only for the code snippets"
assert_contains "$(cat "$STUB_LOG")" "--severities critical high medium low info" \
  "every severity is reported unless the config says otherwise"

# findings/adversarial-risks.md: --risk-* flags reach the aggregator, and a flag
# outranks the environment (which stands in for the config files here).
: > "$STUB_LOG"
SK_RISK_TAGS="from-env" SK_RISK_ASSIGNEE="env@example.com" \
  sk_report my-scan --risk-tags "Team A,Q4" --risk-title-prefix "Acme-Shop" \
                    --risk-exposure employees --risk-separate-packages firebase >/dev/null
log="$(cat "$STUB_LOG")"
assert_contains "$log" "--risk-tags Team A,Q4" "--risk-tags reaches the aggregator"
assert_contains "$log" "--risk-title-prefix Acme-Shop" "--risk-title-prefix reaches the aggregator"
assert_contains "$log" "--risk-exposure employees" "--risk-exposure reaches the aggregator"
assert_contains "$log" "--risk-separate-packages firebase" "--risk-separate-packages reaches the aggregator"
assert_contains "$log" "--risk-assignee env@example.com" "a setting without a flag keeps its configured value"
assert_not_contains "$log" "from-env" "a flag outranks the same setting from the environment"

: > "$STUB_LOG"
SK_RISK_TAGS="from-env" sk_report my-scan --risk-tags "" >/dev/null
assert_not_contains "$(cat "$STUB_LOG")" "from-env" "an empty --risk-tags clears a configured tag list"

: > "$STUB_LOG"
sk_report my-scan >/dev/null
assert_contains "$(cat "$STUB_LOG")" "--risk-exposure internet" \
  "with no flag and no config the documented defaults are passed"
assert_contains "$(sk_report my-scan --risk-exposure everywhere)" "SK_RISK_EXPOSURE must be one of" \
  "an unknown exposure is refused before the aggregator runs"
assert_contains "$(sk_report my-scan --risk-nonsense x)" "unknown option: --risk-nonsense" \
  "an unknown --risk-* flag is refused"

sk_report my-scan --severity critical,high >/dev/null
assert_contains "$(cat "$STUB_LOG")" "--severities critical high" \
  "--severity narrows what the aggregator is asked to report"
assert_contains "$(sk_report my-scan --severity bogus)" "unknown severity 'bogus'" \
  "a bad severity is refused before anything runs"

sk_report "$OLD" >/dev/null
assert_not_contains "$(cat "$STUB_LOG")" ":/src:ro" \
  "a run with no recorded repository gets no source mount"

finish
