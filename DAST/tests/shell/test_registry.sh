#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# The tool registry, and its agreement with the shared aggregator.
#
# dastkit is two halves that never call each other: shell files declare and run
# the tools, and a Python aggregator interprets what they wrote. Nothing at
# runtime notices when the two drift apart — a tool whose precision is changed
# in tools/ but not in aggregate.py silently scores every one of its findings
# wrongly, for ever. These tests are that missing link.
set -u
DIR="$(cd "$(dirname "$0")" && pwd -P)"
. "$DIR/harness.sh"
ROOT="$(cd "$DIR/../.." && pwd -P)"
DK_SOURCE_ONLY=1 . "$ROOT/bin/dastkit"
load_config

files="$(tool_files)"
n="$(printf '%s\n' "$files" | grep -c .)"

suite "the registry is populated"
[ "$n" -ge 20 ] && _t_pass "$n tool files found" \
  || _t_fail "at least 20 tool files" "found $n"

suite "every tool declares a complete metadata block"
ids=""
for f in $files; do
  base="$(basename "$f")"
  load_tool_meta "$f"
  for field in tool_id tool_name tool_scope tool_gate tool_image tool_desc; do
    eval "value=\$$field"
    [ -n "$value" ] && _t_pass "$base sets $field" \
      || _t_fail "$base sets $field" "it is empty, so the tool will not plan"
  done
  [ "$tool_precision" -gt 0 ] 2>/dev/null \
    && _t_pass "$base declares a precision" \
    || _t_fail "$base declares a precision" "got: $tool_precision"
  case " $ids " in
    *" $tool_id "*) _t_fail "$base has a unique id" "$tool_id is already taken" ;;
    *) _t_pass "$base has a unique id" ;;
  esac
  ids="$ids $tool_id"
done

suite "every tool defines and can run tool_run"
for f in $files; do
  base="$(basename "$f")"
  load_tool_meta "$f"
  # load_tool_meta unsets tool_run before sourcing, so this is proof the file
  # defined one rather than inheriting the previous tool's.
  command -v tool_run >/dev/null 2>&1 \
    && _t_pass "$base defines tool_run" \
    || _t_fail "$base defines tool_run" "the runner would have nothing to call"
done

suite "declared scopes and gates are ones the planner understands"
for f in $files; do
  base="$(basename "$f")"
  load_tool_meta "$f"
  case "$tool_scope" in
    probe|web|email|dns|tls) _t_pass "$base declares a known scope" ;;
    *) _t_fail "$base declares a known scope" "got: $tool_scope" ;;
  esac
  case "$tool_gate" in
    host|domain|nodomain|apispec) _t_pass "$base declares a known gate" ;;
    *) _t_fail "$base declares a known gate" "got: $tool_gate" ;;
  esac
done

suite "every declared image resolves to a configured image name"
for f in $files; do
  base="$(basename "$f")"
  load_tool_meta "$f"
  case "$tool_image" in
    "") _t_fail "$base names an image" "empty" ;;
    *:*) _t_pass "$base names a resolved image ($tool_image)" ;;
    *) _t_fail "$base names a resolved image" \
         "got '$tool_image' — the IMAGE_* variable is unset in config/" ;;
  esac
done

suite "a fanout tool names a config variable that exists"
for f in $files; do
  base="$(basename "$f")"
  load_tool_meta "$f"
  [ -n "$tool_fanout" ] || continue
  eval "value=\${$tool_fanout:-}"
  [ -n "$value" ] && _t_pass "$base fans out over \$$tool_fanout ($value)" \
    || _t_fail "$base fans out over \$$tool_fanout" "that variable is unset, so it plans nothing"
done

suite "precision and category agree with the aggregator"
# Read the two tables straight out of aggregate.py rather than importing it, so
# this test needs nothing but bash.
agg="$ROOT/report/aggregate.py"
for f in $files; do
  base="$(basename "$f")"
  load_tool_meta "$f"
  want_prec="$(sed -n '/^TOOL_PRECISION = {/,/^}/p' "$agg" \
    | grep -oE "\"$tool_reports_as\": [0-9]+" | head -n1 | awk '{print $2}')"
  assert_eq "$tool_precision" "${want_prec:-missing}" \
    "$base: precision for '$tool_reports_as' matches aggregate.py"
  want_cat="$(sed -n '/^CATEGORY_OF_TOOL = {/,/^}/p' "$agg" \
    | grep -oE "\"$tool_reports_as\": \"[a-z]+\"" | head -n1 | cut -d'"' -f4)"
  [ -n "$want_cat" ] && _t_pass "$base: '$tool_reports_as' has a category in aggregate.py" \
    || _t_fail "$base: '$tool_reports_as' has a category in aggregate.py" \
               "its findings would be filed as SAST"
done

suite "every tool appears in the README"
for f in $files; do
  base="$(basename "$f")"
  load_tool_meta "$f"
  grep -q "\`$tool_id\`\|$tool_name" "$ROOT/README.md" \
    && _t_pass "$base is documented" \
    || _t_fail "$base is documented" "$tool_name is not mentioned in README.md"
done

finish
