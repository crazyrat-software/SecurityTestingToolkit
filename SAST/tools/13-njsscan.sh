#!/usr/bin/env bash
# njsscan — Node/Express-aware rules (template injection, insecure middleware
# configuration, Express-specific sinks) that generic rulesets tend to miss.
# shellcheck disable=SC2034  # every tool_* field is read by bin/sastkit after sourcing
tool_id="njsscan"
tool_name="njsscan"
tool_category="sast"
tool_image="$IMG_PYTHON"
tool_langs="javascript typescript"
tool_net=0
tool_precision=60
tool_desc="Node.js / Express security linter"

tool_run() {
  sk_docker_run "$SK_CN" "$tool_net" "" "" "$tool_image" \
    njsscan --sarif -o /out/njsscan.sarif /src
}
