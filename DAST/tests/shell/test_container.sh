#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# The container profile every tool runs under.
#
# dastkit's risk is outbound — the target is a third party, and a scan runs
# unattended for hours — so these flags are not a containment boundary the way
# sastkit's read-only mount is. They are there so a scanner that leaks, forks
# or is tampered with upstream takes down its own container and nothing else.
# A flag silently dropped from docker_run is invisible until it matters, so it
# is asserted here instead.
#
# docker is never actually run: a stub earlier on PATH records the command line
# and reports the container as finished, which is also what makes this test
# runnable on a machine with no docker at all.
set -u
DIR="$(cd "$(dirname "$0")" && pwd -P)"
. "$DIR/harness.sh"
ROOT="$(cd "$DIR/../.." && pwd -P)"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"

cat > "$TMP/bin/docker" <<'STUB'
#!/usr/bin/env bash
# Records every invocation, and answers the poll loop so it exits immediately.
printf '%s\n' "$*" >> "$DK_DOCKER_LOG"
case "${1:-}" in
  inspect)
    case "$*" in
      *State.Running*) echo "false" ;;
      *State.ExitCode*) echo "0" ;;
      *) echo "" ;;
    esac ;;
  logs) : ;;
esac
exit 0
STUB
chmod +x "$TMP/bin/docker"
PATH="$TMP/bin:$PATH"
export DK_DOCKER_LOG="$TMP/docker.log"

DK_SOURCE_ONLY=1 . "$ROOT/bin/dastkit"
load_config
PAUSE_FLAG=""

run_and_capture() { # -> the `docker run` line on stdout
  : > "$DK_DOCKER_LOG"
  docker_run "$@" >/dev/null 2>&1
  grep '^run ' "$DK_DOCKER_LOG" | head -n1
}

suite "every container drops privilege"
line="$(run_and_capture dk-test-1 example/image:tag 30 "" "" echo hi)"
assert_contains "$line" "--cap-drop ALL" "all capabilities are dropped"
assert_contains "$line" "--security-opt no-new-privileges" "privilege escalation is blocked"
assert_contains "$line" "--pids-limit 512" "the process count is capped"
assert_contains "$line" "--cpus 2" "CPU is capped"
assert_contains "$line" "--memory 2g" "memory is capped"
assert_contains "$line" "-d --name dk-test-1" "the container is named and detached"
assert_contains "$line" "example/image:tag echo hi" "the image and command come last"

suite "the profile is not silently bypassable"
# A tool that needs more room asks for it by name; nothing else moves.
tool_memory="4g"
line="$(run_and_capture dk-test-2 example/image:tag 30 "" "" echo hi)"
assert_contains "$line" "--memory 4g" "tool_memory raises the ceiling for one tool"
assert_contains "$line" "--cap-drop ALL" "and does not relax anything else"
tool_memory=""

suite "networking is present, because reaching the target is the job"
line="$(run_and_capture dk-test-3 example/image:tag 30 "" "" echo hi)"
assert_not_contains "$line" "--network none" "no container is cut off from the network"
DK_NETWORK="dk-selftest-net"
line="$(run_and_capture dk-test-4 example/image:tag 30 "" "" echo hi)"
assert_contains "$line" "--network dk-selftest-net" "a named network is honoured"
DK_NETWORK=""

suite "mounts and platform are passed through as given"
line="$(run_and_capture dk-test-5 example/image:tag 30 "-v /a/b:/tmp/x:ro" "" echo hi)"
assert_contains "$line" "-v /a/b:/tmp/x:ro" "a read-only mount survives"
DK_PLATFORM="linux/amd64"
line="$(run_and_capture dk-test-6 example/image:tag 30 "" "" echo hi)"
assert_contains "$line" "--platform linux/amd64" "a forced platform is honoured"
DK_PLATFORM=""

suite "the reserved return codes cannot collide with a tool's own exit code"
[ "$RC_PAUSE" -gt 200 ] && _t_pass "the pause code is outside a tool's range" \
  || _t_fail "the pause code is outside a tool's range" "got $RC_PAUSE"
[ "$RC_TIMEOUT" -gt 200 ] && _t_pass "the timeout code is outside a tool's range" \
  || _t_fail "the timeout code is outside a tool's range" "got $RC_TIMEOUT"
assert_ne "$RC_PAUSE" "$RC_TIMEOUT" "and the two are distinct"

suite "the aggregator runs with no network at all"
: > "$DK_DOCKER_LOG"
mkdir -p "$TMP/scan/raw"
printf 'TARGET="example.com"\nSCOPE="web"\nSTARTED_EPOCH="1"\n' > "$TMP/scan/meta.env"
: > "$TMP/scan/tasks.tsv"
run_report "$TMP/scan" >/dev/null 2>&1
line="$(grep '^run ' "$DK_DOCKER_LOG" | head -n1)"
assert_contains "$line" "--network none" "it reads files and needs nothing else"
assert_contains "$line" "--cap-drop ALL" "and drops privilege like every other container"
assert_contains "$line" "-v $TMP/scan:/out" "the results directory is its only mount"

suite "the selftest's assertions are actually able to run"
# They are fed to the container on stdin. Without -i docker does not attach it,
# `python3 -` reads EOF, runs an empty program and exits 0 — and the selftest
# reports success having asserted nothing. That happened; this is the guard.
assert_contains "$(grep -n 'docker run --rm -i' "$ROOT/bin/dastkit")" "docker run --rm -i" \
  "the assertion container attaches stdin"
assert_contains "$(cat "$ROOT/bin/dastkit")" "SELFTEST-VERDICT: pass" \
  "and prints a verdict the shell can check for"
assert_contains "$(cat "$ROOT/bin/dastkit")" "the assertions never ran" \
  "so that producing no verdict at all is itself a failure"

suite "the manifest tells the shared aggregator which kit wrote the directory"
assert_contains "$(cat "$TMP/scan/raw/_manifest.json")" '"kit": "dastkit"' \
  "without it, aggregate.py would read the directory as a sastkit scan"
assert_contains "$(cat "$TMP/scan/raw/_manifest.json")" '"repository": "example.com"' \
  "and the target is carried across"

finish
