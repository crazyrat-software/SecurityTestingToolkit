#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Minimal assertion harness for the shell-side tests.
#
# No bats, no external dependency: these tests cover the target validation, the
# planner and the container profile, so they have to run everywhere `dastkit`
# itself runs, on a fresh clone, before docker has pulled a single image.

DK_TESTS_PASSED=0
DK_TESTS_FAILED=0

_t_pass() { DK_TESTS_PASSED=$((DK_TESTS_PASSED + 1)); printf '  ok   %s\n' "$1"; }
_t_fail() {
  DK_TESTS_FAILED=$((DK_TESTS_FAILED + 1))
  printf '  FAIL %s\n' "$1"
  shift
  local line
  for line in "$@"; do printf '         %s\n' "$line"; done
}

# assert_eq <expected> <actual> <description>
assert_eq() {
  if [ "$1" = "$2" ]; then _t_pass "$3"
  else _t_fail "$3" "expected: $1" "actual:   $2"; fi
}

# assert_ne <unexpected> <actual> <description>
assert_ne() {
  if [ "$1" != "$2" ]; then _t_pass "$3"
  else _t_fail "$3" "should not have been: $1"; fi
}

# assert_contains <haystack> <needle> <description>
assert_contains() {
  case "$1" in
    *"$2"*) _t_pass "$3" ;;
    *)      _t_fail "$3" "expected to contain: $2" "actual: $1" ;;
  esac
}

# assert_not_contains <haystack> <needle> <description>
assert_not_contains() {
  case "$1" in
    *"$2"*) _t_fail "$3" "should not contain: $2" "actual: $1" ;;
    *)      _t_pass "$3" ;;
  esac
}

# assert_ok <description> -- <command...>   (expects exit 0)
assert_ok() {
  local desc="$1"; shift; [ "${1:-}" = "--" ] && shift
  if "$@" >/dev/null 2>&1; then _t_pass "$desc"
  else _t_fail "$desc" "command failed: $*"; fi
}

# assert_fails <description> -- <command...>   (expects non-zero)
assert_fails() {
  local desc="$1"; shift; [ "${1:-}" = "--" ] && shift
  if "$@" >/dev/null 2>&1; then _t_fail "$desc" "command unexpectedly succeeded: $*"
  else _t_pass "$desc"; fi
}

suite() { printf '\n%s\n' "$1"; }

finish() {
  printf '\n  %d passed, %d failed\n' "$DK_TESTS_PASSED" "$DK_TESTS_FAILED"
  [ "$DK_TESTS_FAILED" -eq 0 ]
}
