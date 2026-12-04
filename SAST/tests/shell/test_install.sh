#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Does a copy of this checkout, in an unfamiliar location, still work?
#
# This exists because it did not. `bin/sastkit` carried a hardcoded
# SK_ROOT="/path/to/SAST/" that overwrote the value derived from the
# script's own location, so every clone but one ran the wrong checkout's tool
# scripts — or none at all. Nothing in the suite noticed, because the developer's
# own path was the one hardcoded. These are the assertions that would have.

set -uo pipefail
TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REAL_ROOT="$(cd "$TEST_DIR/../.." && pwd -P)"
# shellcheck source=harness.sh
. "$TEST_DIR/harness.sh"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/sastkit-test.XXXXXX")"
WORK="$(cd "$WORK" && pwd -P)"
trap 'rm -rf "$WORK"' EXIT

# A copy of the checkout somewhere the source tree knows nothing about, with a
# name that will show up plainly in any path that leaks from the original.
CLONE="$WORK/relocated-checkout"
mkdir -p "$CLONE"
( cd "$REAL_ROOT" && tar cf - bin lib tools config docker aggregator examples Makefile ) \
  | ( cd "$CLONE" && tar xf - )

suite "a relocated checkout"

assert_ok "runs at all" -- "$CLONE/bin/sastkit" version

# `path` prints where results go, which is derived from SK_ROOT — so it is the
# cheapest observable proof that SK_ROOT followed the script rather than a
# hardcoded string. It needs no Docker.
out="$("$CLONE/bin/sastkit" path "$WORK" 2>/dev/null)"
assert_contains "$out" "$CLONE/reports/" "reports resolve inside the relocated checkout"
assert_not_contains "$out" "$REAL_ROOT" "no path from the original checkout leaks in"

# `list` reads tools/*.sh through SK_ROOT. If SK_ROOT were wrong this is empty or
# comes from the wrong tree.
out="$("$CLONE/bin/sastkit" list 2>/dev/null)"
assert_contains "$out" "semgrep" "the tool registry loads from the relocated checkout"
assert_contains "$out" "trufflehog" "every tool file is found"

# The tool count has to match the source tree, not merely be non-zero: a partial
# load would still print a plausible-looking table.
expected_tools="$(find "$REAL_ROOT/tools" -name '[0-9]*.sh' -type f | wc -l | tr -d ' ')"
actual_tools="$("$CLONE/bin/sastkit" list 2>/dev/null | tail -n +2 | grep -c .)"
assert_eq "$expected_tools" "$actual_tools" "all $expected_tools tools are registered"

suite "invoked through a symlink on PATH"

# The documented way to install it: `ln -s "$PWD/bin/sastkit" /usr/local/bin`.
# BASH_SOURCE then points at the symlink, whose parent is not the checkout.
mkdir -p "$WORK/bin"
ln -s "$CLONE/bin/sastkit" "$WORK/bin/sastkit"
out="$("$WORK/bin/sastkit" path "$WORK" 2>/dev/null)"
assert_contains "$out" "$CLONE/reports/" "the symlink is resolved back to the checkout"
assert_not_contains "$out" "$WORK/reports" "not to the symlink's own directory"

out="$("$WORK/bin/sastkit" list 2>/dev/null)"
assert_contains "$out" "semgrep" "the tool registry still loads through the symlink"

suite "invoked from an unrelated working directory"

# `sastkit scan .` from inside a repository must not resolve anything relative to
# that repository.
out="$( cd "$WORK" && "$CLONE/bin/sastkit" path "$WORK" 2>/dev/null )"
assert_contains "$out" "$CLONE/reports/" "the cwd does not influence where results go"

suite "housekeeping"

# The environment snapshot is a temp file created on every single invocation.
# Without the EXIT trap that removes it, `sastkit` litters TMPDIR for ever.
leaked_before="$(ls -1 "${TMPDIR:-/tmp}"/sastkit-env.* 2>/dev/null | wc -l | tr -d ' ')"
for _ in 1 2 3; do "$CLONE/bin/sastkit" version >/dev/null 2>&1; done
leaked_after="$(ls -1 "${TMPDIR:-/tmp}"/sastkit-env.* 2>/dev/null | wc -l | tr -d ' ')"
assert_eq "$leaked_before" "$leaked_after" "no temp file is left behind per invocation"

suite "no absolute developer path is baked into the source"

# The general form of the original bug: any absolute path under a home directory
# that was committed by whoever last edited a file.
hits="$( grep -rnE '^[^#]*"(/Users|/home)/[a-z]' \
           "$REAL_ROOT/bin" "$REAL_ROOT/lib" "$REAL_ROOT/tools" "$REAL_ROOT/config" \
           2>/dev/null || true )"
assert_eq "" "$hits" "no hardcoded home-directory path in bin/, lib/, tools/ or config/"

finish
