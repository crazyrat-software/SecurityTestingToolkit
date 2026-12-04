#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# The report and Claude settings: defaults, the severity list and the backend check.
set -u
DIR="$(cd "$(dirname "$0")" && pwd -P)"
. "$DIR/harness.sh"
DK_SOURCE_ONLY=1 . "$DIR/../../bin/dastkit"
load_config

suite "defaults"
assert_eq "0"   "$DK_TRIAGE"        "triage is off by default"
assert_eq "0"   "$DK_CLAUDE_REVIEW" "the review tool is off by default"
assert_eq "all" "$DK_REPORT_SEVERITIES" "every severity is reported"
assert_eq "1"   "$DK_REPORT_FULL"   "report-full.html is written"

suite "normalise_severities"
assert_eq "critical high" "$(normalise_severities 'Critical,high')" "case and commas are cleaned"
assert_eq "critical high medium low info" "$(normalise_severities all)" "all expands"
assert_eq "high" "$(normalise_severities 'high high')" "duplicates collapse"
assert_fails "an unknown severity is refused" -- normalise_severities urgent

suite "claude_preflight"
DK_CLAUDE_BACKEND=api; unset ANTHROPIC_API_KEY
assert_fails "the api backend needs a key in the environment" -- claude_preflight
ANTHROPIC_API_KEY=x
assert_ok "and passes with one" -- claude_preflight
DK_CLAUDE_BACKEND=nonsense
assert_fails "an unknown backend is refused" -- claude_preflight
DK_CLAUDE_BACKEND=bedrock; AWS_REGION=eu-west-1; unset AWS_ACCESS_KEY_ID AWS_BEARER_TOKEN_BEDROCK
assert_fails "bedrock needs credentials" -- claude_preflight

suite "iso_utc"
assert_eq "1970-01-01T00:00:00Z" "$(iso_utc 0)" "epoch seconds become an ISO timestamp"

finish
