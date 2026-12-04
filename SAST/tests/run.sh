#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# Run every test that does not need Docker.
#
# The Docker-dependent proof — that each of the seventeen tools still finds what
# it is supposed to find in a real repository — is `sastkit selftest`, which is
# slower by three orders of magnitude and belongs in CI, not in the edit loop.
#
#   tests/run.sh            everything
#   tests/run.sh shell      the orchestrator's guards only
#   tests/run.sh python     the aggregator only

set -uo pipefail
TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
what="${1:-all}"
rc=0

if [ "$what" = "all" ] || [ "$what" = "shell" ]; then
  printf '\n=== shell: the orchestrator, its guards and its config boundary ===\n'
  for t in "$TEST_DIR"/shell/test_*.sh; do
    printf '\n--- %s\n' "$(basename "$t")"
    bash "$t" || rc=1
  done
fi

if [ "$what" = "all" ] || [ "$what" = "python" ]; then
  printf '\n=== python: the aggregator ===\n'
  if python3 -c 'import pytest' >/dev/null 2>&1; then
    ( cd "$TEST_DIR" && python3 -m pytest -q ) || rc=1
  else
    printf '  ! pytest is not installed — skipping the aggregator tests\n'
    printf '    pip install pytest    (or: python3 -m venv .venv && .venv/bin/pip install pytest)\n'
    # Syntax alone is still worth checking when the suite cannot run.
    python3 -m py_compile "$TEST_DIR/../aggregator/aggregate.py" || rc=1
  fi
fi

printf '\n'
[ "$rc" -eq 0 ] && printf 'all tests passed\n' || printf 'TESTS FAILED\n'
exit "$rc"
