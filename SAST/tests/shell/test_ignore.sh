#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# .sastkitignore parsing (sk_ignore_patterns).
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

suite "sk_ignore_patterns"

SK_REPO="$WORK"
assert_eq "" "$(sk_ignore_patterns)" "no file yields nothing"

printf '# comment\n\n  build/  \n/SAST/tests/\n!keep/\n:include x\n*.min.js\r\n' > "$WORK/.sastkitignore"
assert_eq "build/
SAST/tests/
*.min.js" "$(sk_ignore_patterns)" \
  "comments, blanks, negations and :include dropped; whitespace, CR and leading / trimmed"

assert_eq "" "$(SK_USE_IGNOREFILE=0 sk_ignore_patterns)" "SK_USE_IGNOREFILE=0 switches the file off"

suite "sk_ignore_regex"

re="$(sk_ignore_regex 'tests/')"
assert_eq '(^|/)tests(/|$)' "$re" "a directory matches on a component boundary"
assert_ok    "dir matches a nested path"   -- sh -c "printf '%s' /src/a/tests/x.py | grep -Eq '$re'"
assert_fails "dir does not match a prefix" -- sh -c "printf '%s' /src/a/mytests/x.py | grep -Eq '$re'"
re="$(sk_ignore_regex '*.min.js')"
assert_ok    "file glob matches"           -- sh -c "printf '%s' a/b/x.min.js | grep -Eq '$re'"
assert_fails "file glob dot is literal"    -- sh -c "printf '%s' a/b/x_minXjs | grep -Eq '$re'"
re="$(sk_ignore_regex 'SAST/examples/')"
assert_ok    "a path pattern matches"      -- sh -c "printf '%s' /src/SAST/examples/a.py | grep -Eq '$re'"

finish
