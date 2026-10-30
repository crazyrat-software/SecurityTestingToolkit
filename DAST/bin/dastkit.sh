#!/usr/bin/env bash
# =============================================================================
# dastkit - container-driven DAST toolkit
#
# Host requirements: bash 3.2+ and docker. Nothing else is installed on the
# host. Every scanning tool runs inside a docker container; every file
# (including temporary state and raw output) lives in this folder.
#
# Scope groups (each covered by >=2 independent tools for cross-validation):
#   web    http/https/api     ZAP + Nuclei + Nikto + WhatWeb + wafw00f
#   email  smtp/imap/pop3     Nmap NSE + testssl.sh + mailenum + swaks + checkdmarc
#   dns    records/subdomains dnsrecon + subfinder + theHarvester + Nmap + dnsx + dnstwist
#
# Every tool is one file in tools/, declaring its metadata and a tool_run
# function; nothing in this script knows any tool by name. The report is built
# by report/aggregate.py, which is byte-for-byte the same file sastkit uses.
# Optionally Claude takes part, in two separate roles (see triage/triage.py): a
# review of the captured tool output before aggregation, and a triage of the
# finished report-full.html afterwards. Both are off by default.
#
# See: ./bin/dastkit.sh help
# =============================================================================

set -u

DK_VERSION="1.1.0"

# Derived from this file's own location, not from $0, so it is right whether
# bin/dastkit.sh was executed, invoked through a symlink on PATH, or sourced by
# the test suite. Symlinks are resolved first for the same reason: putting the
# script on PATH with `ln -s` is the documented install, and BASH_SOURCE would
# otherwise point at the symlink's directory rather than the checkout.
dk_self="${BASH_SOURCE[0]:-$0}"
while [ -L "$dk_self" ]; do
  dk_link="$(readlink "$dk_self")"
  case "$dk_link" in
    /*) dk_self="$dk_link" ;;
    *)  dk_self="$(dirname "$dk_self")/$dk_link" ;;
  esac
done
DK_ROOT="$(cd "$(dirname "$dk_self")/.." && pwd -P)"
unset dk_self dk_link
CFG="$DK_ROOT/config"
TPL_DIR="$DK_ROOT/templates"
REPORTS_DIR="$DK_ROOT/reports"
LOGS_DIR="$DK_ROOT/logs"

# ---------------------------------------------------------------- colors ----
if [ -t 1 ]; then
  C_R=$'\033[31m'; C_G=$'\033[32m'; C_Y=$'\033[33m'; C_B=$'\033[34m'
  C_D=$'\033[2m';  C_W=$'\033[1m'; C_N=$'\033[0m'
else
  C_R=""; C_G=""; C_Y=""; C_B=""; C_D=""; C_W=""; C_N=""
fi

ts()   { date +%H:%M:%S; }
log()  { printf '%s[%s]%s %s\n' "$C_D" "$(ts)" "$C_N" "$*"; }
ok()   { log "${C_G}${*}${C_N}"; }
warn() { log "${C_Y}${*}${C_N}"; }
err()  { log "${C_R}${*}${C_N}"; }
die()  { err "$*"; exit 1; }
banner() { printf '\n%s== %s ==%s\n' "$C_B" "$*" "$C_N"; }

# ------------------------------------------------------------- config -------
# Documented precedence is config file -> environment -> CLI flag. A config file
# assigns unconditionally, so sourcing one after the environment is read would
# silently reverse the first half of that. The environment's values are
# therefore captured once, before any config file is read, and reapplied
# afterwards; flags are applied later still, by the command that parsed them.
DK_ENV_KEYS="DK_MEMORY DK_CPUS DK_PIDS DK_PLATFORM DK_NETWORK DK_DEBUG
             DK_FAIL_ON DK_MIN_CONFIDENCE DK_REPORT_SEVERITIES DK_REPORT_FULL
             DK_CLAUDE_REVIEW DK_TRIAGE DK_CLAUDE_BACKEND DK_CLAUDE_MODEL"

capture_env_overrides() {
  local k v
  for k in $DK_ENV_KEYS; do
    eval "v=\${$k:-}"
    [ -n "$v" ] && eval "DK_ENV_$k=\"\$v\""
  done
  return 0
}

apply_env_overrides() {
  local k v
  for k in $DK_ENV_KEYS; do
    eval "v=\${DK_ENV_$k:-}"
    [ -n "$v" ] && eval "$k=\"\$v\""
  done
  return 0
}

load_config() {
  [ -f "$CFG/dastkit.conf" ] && . "$CFG/dastkit.conf"
  local f
  for f in "$CFG"/web/*.conf "$CFG"/email/*.conf "$CFG"/dns/*.conf; do
    [ -f "$f" ] && . "$f"
  done
  # Loaded last so it wins: `bin/dastkit.sh pin` writes image digests here, and
  # `unpin` deletes it. See cmd_pin for what pinning does and does not freeze.
  [ -f "$CFG/images.lock" ] && . "$CFG/images.lock"
  # fallbacks (config files are the source of truth when present)
  : "${IMAGE_ZAP:=ghcr.io/zaproxy/zaproxy:stable}"
  : "${IMAGE_NUCLEI:=projectdiscovery/nuclei:latest}"
  : "${IMAGE_SUBFINDER:=projectdiscovery/subfinder:latest}"
  : "${IMAGE_NMAP:=dastkit/nmap:local}"
  : "${IMAGE_TESTSSL:=dastkit/testssl:local}"
  : "${IMAGE_PYTOOLS:=dastkit/pytools:local}"
  : "${IMAGE_THEHARVESTER:=dastkit/theharvester:local}"
  : "${IMAGE_WEBSCAN:=dastkit/webscan:local}"
  : "${IMAGE_DNSX:=projectdiscovery/dnsx:latest}"
  : "${IMAGE_REPORT:=dastkit/report:local}"
  : "${IMAGE_TRIAGE:=dastkit/triage:local}"
  : "${WEB_PORTS:=80,443,8080,8443,8888,3000}"
  : "${EMAIL_PORTS:=25,465,110,143,146,993,995}"
  : "${MAX_WEB_TARGETS:=4}"
  : "${RECON_MAX_HOSTS:=10}"
  : "${PAUSE_ON_FAIL:=0}"
  # Throttling / WAF evasion. See apply_throttle_profile below.
  : "${THROTTLE:=0}"
  : "${TASK_DELAY:=0}"
  : "${WEB_TARGET_DELAY:=0}"
  # Container profile, applied to every tool. See docker_run for why.
  : "${DK_MEMORY:=2g}"
  : "${DK_CPUS:=2}"
  : "${DK_PIDS:=512}"
  : "${DK_PLATFORM:=}"
  : "${DK_NETWORK:=}"
  : "${DK_DEBUG:=0}"
  # Report gating, passed straight through to the shared aggregator.
  : "${DK_FAIL_ON:=none}"
  : "${DK_MIN_CONFIDENCE:=0}"
  # Which severities the report shows, and what the full edition carries.
  : "${DK_REPORT_SEVERITIES:=all}"
  : "${DK_REPORT_FULL:=1}"
  : "${DK_REPORT_MAX_EVIDENCE_LINES:=60}"
  : "${DK_REPORT_REDACT_SECRETS:=1}"
  # Claude, in two optional roles. See config/dastkit.conf.
  : "${DK_CLAUDE_REVIEW:=0}"
  : "${DK_CLAUDE_REVIEW_GENERAL:=1}"
  : "${DK_CLAUDE_CHECKS:=}"
  : "${DK_CLAUDE_CUSTOM_CHECKS:=}"
  : "${DK_CLAUDE_CHECK_SEVERITY:=}"
  : "${DK_CLAUDE_REVIEW_TIMEOUT:=3600}"
  : "${DK_CLAUDE_REVIEW_REQUIRED:=0}"
  : "${DK_CLAUDE_BACKEND:=subscription}"
  : "${DK_CLAUDE_MODEL:=}"
  : "${DK_CLAUDE_CALL_TIMEOUT:=900}"
  : "${DK_CLAUDE_EXPOSURE:=unknown}"
  : "${DK_CLAUDE_APP_CONTEXT:=}"
  : "${DK_CLAUDE_VERSION:=latest}"
  : "${DK_CLAUDE_NETWORK:=bridge}"
  : "${DK_TRIAGE:=0}"
  : "${DK_TRIAGE_SEVERITIES:=critical high}"
  : "${DK_TRIAGE_MAX_FINDINGS:=40}"
  : "${DK_TRIAGE_BATCH_SIZE:=5}"
  : "${DK_TRIAGE_TIMEOUT:=3600}"
  : "${DK_TRIAGE_REQUIRED:=0}"
  : "${TMO_PROBE:=180}"
  : "${TMO_ZAP:=1800}"
  : "${TMO_NUCLEI:=900}"
  : "${TMO_NMAP:=600}"
  : "${TMO_TESTSSL:=900}"
  : "${TMO_MAIL_ENUM:=900}"
  : "${TMO_DNS:=600}"
  : "${TMO_RECON:=900}"
  : "${ZAP_SPIDER_MINS:=15}"
  : "${ZAP_EXTRA_ARGS:=-I}"
  : "${ZAP_THREADS_PER_HOST:=}"  # empty = ZAP's own default; "1" serializes requests to the host (throttle)
  : "${ZAP_DELAY_MS:=0}"         # ms the active scanner waits between requests, 0 = off (throttle)
  : "${NUCLEI_TAGS:=vuln,exposure,misconfig,tech}"
  : "${NUCLEI_SEVERITY:=info,low,medium,high,critical}"
  : "${NUCLEI_CONCURRENCY:=10}"
  : "${NUCLEI_RATE_LIMIT:=150}"  # max requests/second, nuclei's own default (throttle)
  : "${NUCLEI_TIMEOUT:=10}"
  : "${NUCLEI_RETRIES:=1}"
  : "${NUCLEI_EXTRA_ARGS:=}"
  : "${NMAP_MAIL_SCRIPTS:=smtp-enum-users,smtp-open-relay,smtp-starttls,imaptls,imap-protocols,pop3-info,pop3-enum-users}"
  : "${NMAP_MAIL_EXTRA:=}"
  : "${TESTSSL_EXTRA_ARGS:=}"
  : "${TESTSSL_EXTRA_TARGETS:=}"
  : "${USERENUM_WORDLIST:=tools/wordlists/users.txt}"
  : "${USERENUM_TIMEOUT:=10}"
  : "${DNSRECON_TYPES:=std axfr srv brt}"
  : "${DNSRECON_WORDLIST:=tools/wordlists/subdomains.txt}"
  : "${DNSRECON_EXTRA_ARGS:=}"
  : "${SUBFINDER_EXTRA_ARGS:=}"
  : "${THEHARVESTER_SOURCES:=certspotter,crtsh,hackertarget,otx,dnsdumpster}"
  : "${THEHARVESTER_LIMIT:=200}"
  : "${THEHARVESTER_EXTRA_ARGS:=}"
  : "${NMAP_DNS_SCRIPTS:=dns-srv-enum,dns-version,dns-recursion,dns-zonetransfer}"
  : "${NMAP_DNS_EXTRA:=}"
  : "${API_SPEC:=}"
  # --- added web tools ---
  : "${TMO_NIKTO:=1500}"
  : "${NIKTO_PAUSE:=1}"          # seconds between tests (throttle)
  : "${NIKTO_MAXTIME:=20m}"      # hard cap per host
  : "${NIKTO_TUNING:=}"          # empty = default test set (see nikto -Help)
  : "${NIKTO_EXTRA_ARGS:=}"
  : "${TMO_WHATWEB:=300}"
  : "${WHATWEB_AGGRESSION:=1}"   # 1=stealthy (throttle); 3=aggressive
  : "${WHATWEB_WAIT:=0}"         # seconds between requests, 0 = off (throttle)
  : "${WHATWEB_EXTRA_ARGS:=}"
  : "${TMO_WAFW00F:=300}"
  : "${WAFW00F_EXTRA_ARGS:=}"
  # --- added dns tools ---
  : "${TMO_DNSX:=300}"
  : "${DNSX_RATELIMIT:=50}"      # dns requests/second (throttle)
  : "${DNSX_EXTRA_ARGS:=}"
  : "${TMO_DNSTWIST:=1500}"
  : "${DNSTWIST_THREADS:=8}"
  : "${DNSTWIST_FUZZERS:=}"      # empty = all fuzzers; e.g. "homoglyph,addition"
  : "${DNSTWIST_REGISTERED:=1}"  # 1 = only report registered look-alike domains
  : "${DNSTWIST_EXTRA_ARGS:=}"
  # --- added email tools ---
  : "${TMO_CHECKDMARC:=300}"
  : "${CHECKDMARC_WAIT:=1}"      # seconds between DNS queries (throttle)
  : "${CHECKDMARC_EXTRA_ARGS:=}"
  : "${TMO_SWAKS:=300}"
  : "${SWAKS_EXTRA_ARGS:=}"
  PROBE_PORTS="$WEB_PORTS,$EMAIL_PORTS"
  apply_env_overrides
  [ "${THROTTLE:-0}" = "1" ] && apply_throttle_profile
}

# THROTTLE=1 (config file, or `scan --throttle`, which sets it and re-applies
# this after load_config the same way it re-applies --network/--fail-on/etc.)
# pins every rate/delay knob below to a conservative fixed value, overriding
# whatever the config files said. It trades scan speed for a much lower chance
# of a WAF, IPS or plain rate-limiter cutting the scan off partway through -
# see the "Throttling / WAF evasion" block in config/dastkit.conf. It is a
# blunt, scan-wide switch; the same variables can be tuned individually
# instead, in dastkit.conf and each tool's file under config/web/.
apply_throttle_profile() {
  log "throttle: WAF-friendly profile applied for this run"
  TASK_DELAY=5             # between every task in the queue, any scope
  WEB_TARGET_DELAY=3       # between per-URL requests inside one web tool's task
  ZAP_THREADS_PER_HOST=1
  ZAP_DELAY_MS=250
  NUCLEI_CONCURRENCY=5
  NUCLEI_RATE_LIMIT=20
  NIKTO_PAUSE=2
  WHATWEB_AGGRESSION=1
  WHATWEB_WAIT=2
  DNSX_RATELIMIT=10
  CHECKDMARC_WAIT=2
}

# Must run before any config file is sourced - see load_config.
capture_env_overrides

# ------------------------------------------------------------- helpers ------
require_docker() {
  command -v docker >/dev/null 2>&1 || die "docker not found (it is the only host requirement)"
  docker info >/dev/null 2>&1 || die "docker daemon not reachable - is docker running?"
}

require_images_all() {
  local img missing=""
  for img in "$IMAGE_ZAP" "$IMAGE_NUCLEI" "$IMAGE_SUBFINDER" \
             "$IMAGE_NMAP" "$IMAGE_TESTSSL" "$IMAGE_PYTOOLS" "$IMAGE_THEHARVESTER" \
             "$IMAGE_WEBSCAN" "$IMAGE_DNSX" "$IMAGE_REPORT"; do
    docker image inspect "$img" >/dev/null 2>&1 || missing="$missing $img"
  done
  [ -n "$missing" ] && die "missing container image(s):$missing
Run first:  $0 init"
}

is_ip() {
  case "$1" in
    ''|*[!0-9.]*|*.*.*.*.*) return 1 ;;
  esac
  local -a o=()
  IFS='.' read -ra o <<< "$1"
  [ "${#o[@]}" -eq 4 ] || return 1
  local p
  for p in ${o[@]+"${o[@]}"}; do
    case "$p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p" -le 255 ] 2>/dev/null || return 1
  done
  return 0
}

validate_target() {
  is_ip "$1" && return 0
  local d
  # Surrounding whitespace is trimmed, because it is a paste artefact. Interior
  # whitespace is NOT removed: deleting it turned "a.com b.com" into the single
  # valid-looking host "a.comb.com", and a validator that silently rewrites its
  # input into something acceptable is how a scan ends up aimed at a host
  # nobody named.
  d="$(printf '%s' "$1" | tr 'A-Z' 'a-z' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  [ "${#d}" -le 253 ] || return 1
  printf '%s' "$d" | grep -qE '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$'
}

target_slug() { # target -> a name safe for a directory and a container name
  printf '%s' "$1" | tr 'A-Z' 'a-z' | tr -c 'a-z0-9' '-' | sed 's/^-*//; s/-*$//' | cut -c1-32
}

# Runs live where their reports do, as SAST's do:
#   reports/<target>/<UTC timestamp>/    one run: recon and scan phases together
#   reports/<target>/latest              -> the newest run
# A run's id, used in container and log names, is "<target>-<timestamp>".
is_run_dir() { [ -f "$1/tasks.tsv" ] && [ -f "$1/meta.env" ]; }

scan_id() { # sdir -> <target>-<timestamp>
  printf '%s-%s' "$(basename "$(dirname "$1")")" "$(basename "$1")"
}

new_run_dir() { # target -> creates and prints reports/<target>/<timestamp>
  local base d
  base="$REPORTS_DIR/$(target_slug "$1")"
  mkdir -p "$base"
  d="$base/$(date -u +%Y%m%dT%H%M%SZ)"
  while ! mkdir "$d" 2>/dev/null; do sleep 1; d="$base/$(date -u +%Y%m%dT%H%M%SZ)"; done
  ln -sfn "$(basename "$d")" "$base/latest" 2>/dev/null || true
  printf '%s' "$d"
}

# Drop a run that never started, and repoint latest at what is left.
discard_run_dir() { # sdir
  local base d best=""
  base="$(dirname "$1")"
  rm -rf "$1"
  for d in "$base"/*/; do d="${d%/}"; [ -L "$d" ] || ! is_run_dir "$d" || best="$d"; done
  if [ -n "$best" ]; then ln -sfn "$(basename "$best")" "$base/latest"
  else rm -f "$base/latest"; rmdir "$base" 2>/dev/null || true; fi
}

set_meta() { # sdir KEY value
  local tmp; tmp="$(mktemp)"
  grep -v "^$2=" "$1/meta.env" > "$tmp"; printf '%s="%s"\n' "$2" "$3" >> "$tmp"
  cat "$tmp" > "$1/meta.env"; rm -f "$tmp"
}

yn() { # prompt default(y|n)
  local prompt="$1" def="${2:-y}" ans
  printf '%s' "$prompt"
  read -r ans || ans=""
  ans="$(printf '%s' "$ans" | tr 'A-Z' 'a-z' | tr -d ' ')"
  [ -z "$ans" ] && ans="$def"
  case "$ans" in y|yes) return 0 ;; *) return 1 ;; esac
}

validate_scope() { # raw scope string -> sets SCOPE_NORM
  local -a sp=()
  IFS=',' read -ra sp <<< "$1"
  [ "${#sp[@]}" -gt 0 ] || return 1
  local p out=""
  for p in ${sp[@]+"${sp[@]}"}; do
    p="$(printf '%s' "$p" | tr -d ' ' | tr 'A-Z' 'a-z')"
    case "$p" in
      web|email|dns) : ;;
      *) return 1 ;;
    esac
    case ",$out," in *",$p,"*) : ;; *) out="${out:+$out,}$p" ;; esac
  done
  SCOPE_NORM="$out"
  [ -n "$out" ]
}

# ------------------------------------------------------------- scan state ---
CUR_SDIR=""; SI=""; PAUSE_FLAG=""
CUR_CONTAINER=""; CUR_TASK=""

# docker_run sentinel return codes. These must stay outside the range a real
# containerised tool can exit with (0-~130) so a tool that legitimately exits
# 3 or 4 is never mistaken for a pause/timeout. (bash return is 0-255.)
RC_PAUSE=201      # scan pause requested mid-container
RC_TIMEOUT=202    # container exceeded its timeout and was stopped

init_scan_dir() { # sdir target domain hosts scope
  local sdir="$1"
  mkdir -p "$sdir/raw"
  cat > "$sdir/meta.env" <<EOF
SI="$(scan_id "$sdir")"
TARGET="$2"
DOMAIN="$3"
HOSTS="$4"
SCOPE="$5"
CREATED="$(date '+%Y-%m-%d %H:%M:%S')"
STARTED_EPOCH="$(date +%s)"
EOF
  : > "$sdir/tasks.tsv"
  echo 0 > "$sdir/.seq"
}

# add_task SCOPE TOOL_ID HOST TOOLFILE ARGS REPORTS_AS   (uses CUR_SDIR)
#
# Columns, tab separated: id, status, scope, tool, host, tool file, args, log,
# reports-as. Column 4 is the id an operator recognises and column 9 the name
# the tool's findings arrive under, which differ wherever one program covers
# several scopes — three of these tasks are nmap. The report rolls tool health
# up by column 9 and shows column 4 in the task list.
add_task() {
  local seq logf
  seq="$(cat "$CUR_SDIR/.seq" 2>/dev/null)"
  [ -n "$seq" ] || seq=0
  seq=$((seq + 1))
  echo "$seq" > "$CUR_SDIR/.seq"
  if [ -n "$5" ]; then logf="raw/$2-$5-$3.log"; else logf="raw/$2-$3.log"; fi
  printf 't%03d\tpending\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$seq" "$1" "$2" "$3" "$4" "$5" "$logf" "$6" >> "$CUR_SDIR/tasks.tsv"
}

set_task() { # sdir id status
  local tmp
  tmp="$(mktemp)"
  awk -F'\t' -v OFS='\t' -v id="$2" -v st="$3" '$1==id{$2=st}1' \
    "$1/tasks.tsv" > "$tmp" && mv "$tmp" "$1/tasks.tsv"
}

count_tasks() { # sdir status
  awk -F'\t' -v s="$2" '$2==s{c++} END{print c+0}' "$1/tasks.tsv" 2>/dev/null
}

resolve_scan() { # [target | target/timestamp | path] -> full run dir path
  local name="${1:-}" d best="" best_m=0 m
  if [ -n "$name" ]; then
    # <target>-<timestamp>, the id printed in hints and used in container names
    case "$name" in
      */*) : ;;
      *-2[0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z)
        name="${name%-*}/${name##*-}" ;;
    esac
    for d in "$name" "$REPORTS_DIR/$name" "$REPORTS_DIR/$(target_slug "$name")"; do
      [ -d "$d" ] || continue
      d="$(cd "$d" && pwd -P)"
      if is_run_dir "$d"; then echo "$d"; return 0; fi
      if [ -d "$d/latest" ] && is_run_dir "$d/latest"; then (cd "$d/latest" && pwd -P); return 0; fi
    done
    err "no such run: $name (see: $0 list)"; return 1
  fi
  for d in "$REPORTS_DIR"/*/*/; do
    d="${d%/}"
    if [ -L "$d" ] || ! is_run_dir "$d"; then continue; fi
    m="$(stat -c %Y "$d/meta.env" 2>/dev/null || stat -f %m "$d/meta.env" 2>/dev/null || echo 0)"
    [ "$m" -ge "$best_m" ] && { best_m="$m"; best="$d"; }
  done
  [ -n "$best" ] || { err "no scans found yet"; return 1; }
  echo "$best"
}

# ------------------------------------------------------------- docker core --
# docker_run NAME IMAGE TIMEOUT MOUNTS LOGFILE cmd...
# Runs detached, polls, captures logs to LOGFILE, leaves the container stopped
# so its output can still be fetched with docker cp.
# rc: 0=ok  1=failed-to-start  $RC_PAUSE=paused  $RC_TIMEOUT=timeout  <n>=exit code
#
# Detached-and-polled rather than foreground, because that is what makes the
# pause model work: the poller can see the flag appear, stop the container
# cleanly and requeue the task. It is also why the timeout is enforced here
# rather than with timeout(1), which macOS does not ship.
#
# The container profile is the same for every tool: no capabilities, no
# privilege escalation, and a ceiling on memory, CPU and processes. dastkit's
# risk is outbound rather than inbound — the target is a third party, not
# untrusted input — so unlike sastkit these limits are not a containment
# boundary. They are there so that a scanner that leaks, forks or wedges takes
# down its own container and nothing else, and so that a compromised or
# tampered tool image cannot reach the host from a scan that runs for hours.
# Networking is deliberately NOT dropped: reaching the target is the job.
docker_run() {
  local name="$1" image="$2" tmo="$3" mounts="$4" logf="$5"
  shift 5
  CUR_CONTAINER="$name"

  local -a dargs=(run -d --name "$name")
  [ -n "${DK_PLATFORM:-}" ] && dargs+=(--platform "$DK_PLATFORM")
  [ -n "${DK_NETWORK:-}" ] && dargs+=(--network "$DK_NETWORK")
  dargs+=(
    --security-opt no-new-privileges
    --cap-drop ALL
    --memory "${tool_memory:-${DK_MEMORY:-2g}}"
    --cpus "${DK_CPUS:-2}"
    --pids-limit "${DK_PIDS:-512}"
  )
  # $mounts is a pre-quoted string built by the calling tool; it stays unquoted
  # on purpose so its flags split into separate arguments.
  # shellcheck disable=SC2206
  dargs+=($mounts "$image" "$@")

  [ "${DK_DEBUG:-0}" = "1" ] && log "${C_D}docker ${dargs[*]}${C_N}"
  if ! docker "${dargs[@]}" >/dev/null 2>&1; then
    CUR_CONTAINER=""
    err "cannot start container $name"
    return 1
  fi

  local end=$((SECONDS + tmo)) st=0
  while [ "$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = "true" ]; do
    if [ -n "$PAUSE_FLAG" ] && [ -f "$PAUSE_FLAG" ]; then
      warn "pause requested - stopping current task"
      docker stop "$name" >/dev/null 2>&1
      st=$RC_PAUSE; break
    fi
    if [ "$SECONDS" -ge "$end" ]; then
      err "timeout after ${tmo}s - stopping $name"
      docker stop -t 15 "$name" >/dev/null 2>&1
      st=$RC_TIMEOUT; break
    fi
    sleep 3
  done
  CUR_CONTAINER=""
  if [ -n "$logf" ]; then
    docker logs "$name" > "$logf" 2>&1 || true
  fi
  [ "$st" -ne 0 ] && return "$st"
  local ec
  ec="$(docker inspect -f '{{.State.ExitCode}}' "$name" 2>/dev/null)"
  [ -n "$ec" ] || ec=1
  return "$ec"
}

docker_fetch() { # name container-path host-path
  docker cp "$1:$2" "$3" 2>/dev/null || warn "tool produced no output at $2 (container $1)"
}

docker_cleanup() {
  docker rm -f "$1" >/dev/null 2>&1 || true
}

# ------------------------------------------------------------- port logic ---
# open_ports probe-xml -> one open port number per line
#
# nmap writes the port number as an attribute, `<port protocol="tcp"
# portid="25"><state state="open"/>`, not as a <portid> element. Reading it as
# an element silently returned nothing for every real scan, which meant
# web_targets_for always fell back to https on the default port and
# any_email_port was never true — so the whole email scope was skipped on every
# host that had one. Nothing failed; the tasks were simply recorded as "not
# applicable". tests/shell/test_plan.sh pins the real format so it cannot come
# back.
#
# The state is checked as well as the number: a filtered or closed port is in
# the XML too, and scanning one wastes a tool's whole timeout.
open_ports() {
  [ -f "$1" ] || return 0
  tr '<' '\n' < "$1" 2>/dev/null | awk '
    /^port / {
      id = ""
      if (match($0, /portid="[0-9]+"/)) id = substr($0, RSTART + 8, RLENGTH - 9)
      next
    }
    /^state / { if (id != "" && $0 ~ /state="open"/) { print id; id = "" } }
  ' | sort -n -u
}

web_targets_for() { # sdir host -> one URL per line (capped at MAX_WEB_TARGETS)
  # Assigned on separate lines on purpose: bash expands every argument of a
  # single `local` before assigning any of them, so `local host="$2"
  # xml="...$host..."` reads a $host that is not set yet. It happened to work
  # only because run_loop has a local of the same name in scope.
  local sdir="$1" host="$2"
  local xml="$sdir/raw/nmap-probe-$host.xml"
  # TLS first, then plain, then the rest — because the list is capped at
  # MAX_WEB_TARGETS and dropping the canonical https origin in favour of a
  # development port that happened to be open is exactly the wrong trade.
  local p u tls="" plain="" other="" urls=""
  for p in $(open_ports "$xml"); do
    case "$p" in
      443)  tls="$tls https://$host/" ;;
      8443) tls="$tls https://$host:8443/" ;;
      80)   plain="$plain http://$host/" ;;
      *) case " $WEB_PORTS " in
           *" $p "*) other="$other http://$host:$p/" ;;
         esac ;;
    esac
  done
  urls="$tls $plain $other"
  [ -n "$(printf '%s' "$urls" | tr -d ' ')" ] || urls=" https://$host/"
  for u in $(echo $urls | tr ' ' '\n' | awk '!seen[$0]++' | head -n "$MAX_WEB_TARGETS"); do
    echo "$u"
  done
}

mail_targets_for() { # sdir host -> "scheme://host:port" lines for open mail ports
  local sdir="$1" host="$2"
  local xml="$sdir/raw/nmap-probe-$host.xml"
  local p
  for p in $(open_ports "$xml"); do
    case "$p" in
      25)  echo "smtp://$host:$p" ;;
      465) echo "smtps://$host:$p" ;;
      110) echo "pop3://$host:$p" ;;
      143) echo "imap://$host:$p" ;;
      146) echo "imaps://$host:$p" ;;
      993) echo "imaps://$host:$p" ;;
      995) echo "pops://$host:$p" ;;
    esac
  done
}

any_email_port() {
  [ -n "$(mail_targets_for "$1" "$2")" ]
}

# ------------------------------------------------------------- registry ----
# Every tool is one file in tools/, named NN-<id>.sh, declaring a metadata block
# and a tool_run function. Nothing else in bin/dastkit.sh knows the tools by name:
# the plan is built by walking this directory, and the runner dispatches by
# sourcing the file the plan recorded. Adding a tool is one file, and the test
# suite holds it to the rest — the id has to be unique, the precision has to
# match the aggregator's, and the image has to exist in config/.
tool_files() {
  find "$DK_ROOT/tools" -maxdepth 1 -name '[0-9]*.sh' -type f 2>/dev/null | sort
}

# Load one tool's metadata into the current shell. Every field is reset first,
# so a file that omits one gets the empty default rather than silently
# inheriting the previous tool's value.
load_tool_meta() {
  tool_id=""; tool_name=""; tool_reports_as=""; tool_scope=""; tool_gate=""
  tool_fanout=""; tool_recon=0; tool_image=""; tool_precision=0; tool_desc=""
  tool_memory=""
  unset -f tool_run 2>/dev/null
  # shellcheck source=/dev/null
  . "$1"
  [ -n "$tool_reports_as" ] || tool_reports_as="$tool_id"
}

# Is a tool's scope group part of the scan's scope? The probe belongs to no
# group of its own: it exists to plan the web and email tasks, so it runs when
# either of those was selected and not otherwise.
scope_selected() { # tool_scope scan_scope
  case "$1" in
    probe) case ",$2," in *,web,*|*,email,*) return 0 ;; *) return 1 ;; esac ;;
    *)     case ",$2," in *",$1,"*) return 0 ;; *) return 1 ;; esac ;;
  esac
}

cmd_tools() {
  load_config
  local f
  printf '\n  %-14s %-7s %-13s %-5s %s\n' "ID" "SCOPE" "PLANNED" "PREC" "DESCRIPTION"
  for f in $(tool_files); do
    load_tool_meta "$f"
    printf '  %-14s %-7s %-13s %-5s %s\n' \
      "$tool_id" "$tool_scope" "per-$tool_gate" "$tool_precision" "$tool_desc"
  done
  echo ""
  echo "  'per-host' runs once for every host in scope; 'per-domain' once for the"
  echo "  domain; 'per-nodomain' only when the target is an address and no domain"
  echo "  was given; 'per-apispec' only when --api-spec was passed."
  echo ""
}

# ------------------------------------------------------------- planning -----
# The plan is derived, not hard-coded: every tool in tools/ is offered the scan,
# and its own tool_scope and tool_gate decide whether and how often it appears.
# One consequence worth knowing is the order — every probe runs before every
# ZAP scan, rather than the tasks being grouped by host — which is what lets a
# web task read the port map for any host the moment it starts.
plan_task() { # toolfile host   (uses the tool_* metadata already loaded)
  local file="$1" host="$2" values value
  if [ -n "$tool_fanout" ]; then
    eval "values=\${$tool_fanout:-}"
    for value in $values; do
      add_task "$tool_scope" "$tool_id" "$host" "$(basename "$file")" "$value" "$tool_reports_as"
    done
  else
    add_task "$tool_scope" "$tool_id" "$host" "$(basename "$file")" "" "$tool_reports_as"
  fi
}

build_plan() { # sdir target domain hosts scope
  local sdir="$1" target="$2" domain="$3" hosts="$4" scope="$5"
  CUR_SDIR="$sdir"
  local f h
  for f in $(tool_files); do
    load_tool_meta "$f"
    scope_selected "$tool_scope" "$scope" || continue
    case "$tool_gate" in
      host)     for h in $hosts; do plan_task "$f" "$h"; done ;;
      domain)   [ -n "$domain" ] && plan_task "$f" "$domain" ;;
      nodomain) [ -z "$domain" ] && plan_task "$f" "$target" ;;
      apispec)  [ -n "$API_SPEC" ] && for h in $hosts; do plan_task "$f" "$h"; done ;;
      *)        warn "tool $tool_id declares an unknown gate: $tool_gate" ;;
    esac
  done
}

# Recon is the passive subset: the tools that declare tool_recon=1 send nothing
# to the target, which is the whole reason it is safe to run before the operator
# has decided on a scope.
build_recon_plan() { # sdir domain
  local sdir="$1" domain="$2"
  CUR_SDIR="$sdir"
  local f
  for f in $(tool_files); do
    load_tool_meta "$f"
    [ "$tool_recon" = "1" ] || continue
    # dnsrecon fans out over every record type in a full scan; in recon only the
    # standard record set is wanted, and a brute force certainly is not.
    if [ "$tool_id" = "dnsrecon" ]; then
      add_task recon "$tool_id" "$domain" "$(basename "$f")" std "$tool_reports_as"
    else
      add_task recon "$tool_id" "$domain" "$(basename "$f")" "" "$tool_reports_as"
    fi
  done
}

collect_recon_hosts() { # sdir domain -> stdout: discovered hosts (deduped, no apex)
  local sdir="$1" domain="$2"
  local esc tmp f
  esc="${domain//./\\.}"
  tmp="$(mktemp)"
  for f in "$sdir"/raw/subfinder*.json; do
    [ -f "$f" ] || continue
    grep -oE '"host"[[:space:]]*:[[:space:]]*"[^"]+"' "$f" 2>/dev/null \
      | sed -E 's/.*:[[:space:]]*"([^"]+)".*/\1/' >> "$tmp"
  done
  for f in "$sdir"/raw/theharvester*.json; do
    [ -f "$f" ] || continue
    grep -oE '"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"' "$f" 2>/dev/null \
      | tr -d '"' >> "$tmp"
  done
  grep -E "\.${esc}\$" "$tmp" 2>/dev/null | sort -u
  rm -f "$tmp"
}

# ------------------------------------------------------------- execution ----
on_signal() {
  trap - INT TERM
  if [ -n "$CUR_CONTAINER" ]; then
    warn "stopping container $CUR_CONTAINER ..."
    docker stop -t 10 "$CUR_CONTAINER" >/dev/null 2>&1 || true
  fi
  if [ -n "$CUR_TASK" ] && [ -n "$CUR_SDIR" ]; then
    set_task "$CUR_SDIR" "$CUR_TASK" "pending"
  fi
  [ -n "$PAUSE_FLAG" ] && touch "$PAUSE_FLAG"
  warn "scan paused (task ${CUR_TASK:-?} requeued). resume with: $0 resume ${SI:-<scan-id>}"
  exit 130
}

summary() { # sdir
  local sdir="$1" s
  printf '\n%sScan summary (%s)%s\n' "$C_W" "$(scan_id "$sdir")" "$C_N"
  for s in done failed skipped pending running; do
    printf '  %-8s %s\n' "$s" "$(count_tasks "$sdir" "$s")"
  done
}

show_plan() { # sdir
  local sdir="$1" line
  echo ""
  printf '%sPlanned tasks:%s\n' "$C_W" "$C_N"
  printf '  %-6s %-7s %-14s %s\n' "ID" "SCOPE" "TOOL" "HOST"
  while IFS= read -r line; do
    printf '  %s\n' "$(printf '%s' "$line" | awk -F'\t' '{printf "%-6s %-7s %-14s %s", $1, $3, $4, $5}')"
  done < "$sdir/tasks.tsv"
  echo ""
}

# ------------------------------------------------------------- reporting ----
# The aggregator is shared with sastkit, byte for byte: report/aggregate.py is
# the same file in both toolkits, so a finding reads the same way whether it
# came from source code at rest or from a live system. It decides which half of
# itself to run from raw/_manifest.json, which is why every scan writes one.
json_escape() { # value -> JSON string body
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | tr -d '\n\r\t'
}

# Epoch seconds -> 2026-01-31T12:00:00Z. BSD date (macOS) takes -r, GNU date -d.
iso_utc() {
  date -u -r "$1" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null \
    || date -u -d "@$1" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || true
}

write_manifest() { # sdir
  local sdir="$1" target scope started finished duration line tools="" started_at="" finished_at=""
  target="$(grep '^TARGET=' "$sdir/meta.env" 2>/dev/null | cut -d= -f2- | tr -d '"')"
  scope="$(grep '^SCOPE=' "$sdir/meta.env" 2>/dev/null | cut -d= -f2- | tr -d '"')"
  started="$(grep '^STARTED_EPOCH=' "$sdir/meta.env" 2>/dev/null | cut -d= -f2- | tr -d '"')"
  finished="$(date +%s)"
  duration=0
  case "$started" in
    ''|*[!0-9]*) : ;;
    *) duration=$((finished - started)); started_at="$(iso_utc "$started")" ;;
  esac
  finished_at="$(iso_utc "$finished")"

  # One entry per task, exactly as tasks.tsv recorded it. The aggregator rolls
  # these up per tool; doing it here would throw away which host failed.
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    local tid tstatus ttool treports
    tid="$(printf '%s' "$line" | cut -f1)"
    tstatus="$(printf '%s' "$line" | cut -f2)"
    ttool="$(printf '%s' "$line" | cut -f4)"
    treports="$(printf '%s' "$line" | cut -f9)"
    [ -n "$treports" ] || treports="$ttool"
    tools="$tools{\"task\":\"$(json_escape "$tid")\",\"tool\":\"$(json_escape "$ttool")\",\"reports_as\":\"$(json_escape "$treports")\",\"status\":\"$(json_escape "$tstatus")\"},"
  done < "$sdir/tasks.tsv"
  tools="${tools%,}"

  mkdir -p "$sdir/raw"
  cat > "$sdir/raw/_manifest.json" <<JSON
{
  "kit": "dastkit",
  "version": "$DK_VERSION",
  "repository": "$(json_escape "$target")",
  "languages": "$(json_escape "$scope")",
  "duration_seconds": $duration,
  "timestamp": "$(json_escape "$(scan_id "$sdir")")",
  "started_at": "$started_at",
  "finished_at": "$finished_at",
  "tasks": [$tools]
}
JSON
}

# The aggregator image bakes report/aggregate.py in at build time, so an image
# that merely *exists* is not necessarily the reporting engine in this checkout:
# edit aggregate.py and every later report is still written by the old copy.
# That failure is silent — the scan succeeds, the counts and the printable
# edition are right, and only what the stale engine got wrong is missing. So the
# image carries the digest of the file it was built from, and is rebuilt
# whenever the two diverge. Nothing to rebuild in the common case; docker's
# layer cache makes even the rebuild cheap.
engine_digest() {
  local f="$DK_ROOT/report/aggregate.py"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | cut -d' ' -f1
  else
    sha256sum "$f" | cut -d' ' -f1
  fi
}

image_engine_digest() { # image
  docker image inspect --format '{{index .Config.Labels "kit.engine.sha256"}}' \
    "$1" 2>/dev/null
}

# Builds the aggregator image if it is missing or was built from a different
# aggregate.py. Non-zero only if there is no usable image afterwards.
ensure_report_image() {
  local want built
  want="$(engine_digest)"
  built="$(image_engine_digest "$IMAGE_REPORT")"
  if docker image inspect "$IMAGE_REPORT" >/dev/null 2>&1 &&
     [ -n "$want" ] && [ "$built" = "$want" ]; then
    return 0
  fi
  if docker image inspect "$IMAGE_REPORT" >/dev/null 2>&1; then
    log "the reporting engine changed - rebuilding $IMAGE_REPORT ..."
  else
    log "building $IMAGE_REPORT ..."
  fi
  if docker build -q --label "kit.engine.sha256=$want" -t "$IMAGE_REPORT" \
       -f "$DK_ROOT/report/Dockerfile" "$DK_ROOT/report" >/dev/null 2>&1; then
    return 0
  fi
  # A rebuild can fail for reasons unrelated to the report - no network for the
  # base image, say. An out-of-date engine still writes a report, so say so
  # plainly rather than losing a scan that has already run.
  if docker image inspect "$IMAGE_REPORT" >/dev/null 2>&1; then
    warn "could not rebuild $IMAGE_REPORT - reporting with the previously built engine"
    return 0
  fi
  return 1
}

# Validate the gate and the reporting severities, and normalise the latter into
# DK_REPORT_SEVERITIES as a space-separated list. Dies on a bad value.
normalise_severities() { # list -> normalised list on stdout, rc 1 + the bad word
  local raw word out="" all="critical high medium low info"
  raw="$(printf '%s' "$1" | tr 'A-Z,' 'a-z ')"
  for word in $raw; do
    if [ "$word" = "all" ]; then out="$all"; break; fi
    case " $all " in *" $word "*) : ;; *) printf '%s' "$word"; return 1 ;; esac
    case " $out " in *" $word "*) : ;; *) out="${out:+$out }$word" ;; esac
  done
  [ -n "$out" ] || out="$all"
  printf '%s' "$out"
}

check_gate_and_severities() {
  case "$DK_FAIL_ON" in
    none|info|low|medium|high|critical) : ;;
    *) die "invalid --fail-on: $DK_FAIL_ON (none|info|low|medium|high|critical)" ;;
  esac
  local norm
  norm="$(normalise_severities "${DK_REPORT_SEVERITIES:-all}")" \
    || die "unknown severity '$norm' in DK_REPORT_SEVERITIES / --severity - use: critical high medium low info, or all"
  DK_REPORT_SEVERITIES="$norm"
}

run_report() { # sdir
  local sdir="$1"
  ensure_report_image || die "could not build $IMAGE_REPORT"
  write_manifest "$sdir"
  local -a args
  args=(--results /out
        --fail-on "${DK_FAIL_ON:-none}" --min-confidence "${DK_MIN_CONFIDENCE:-0}"
        --severities "${DK_REPORT_SEVERITIES:-all}"
        --max-snippet-lines "${DK_REPORT_MAX_EVIDENCE_LINES:-60}")
  [ "${DK_REPORT_FULL:-1}" = "1" ] || args+=(--no-full-report)
  [ "${DK_REPORT_REDACT_SECRETS:-1}" = "1" ] || args+=(--no-redact)
  # A scan that has been through Claude keeps what it added whenever its reports
  # are rewritten: the review's findings, and triage's annotations.
  [ -f "$sdir/findings/claude-review.json" ] && args+=(--claude-review /out/findings/claude-review.json)
  [ -f "$sdir/findings/triage.json" ] && args+=(--triage /out/findings/triage.json)
  docker run --rm \
    --security-opt no-new-privileges --cap-drop ALL \
    --memory "${DK_MEMORY:-2g}" --pids-limit "${DK_PIDS:-512}" \
    --network none \
    -v "$sdir":/out \
    "$IMAGE_REPORT" "${args[@]}"
}

# The aggregator runs as root, the Claude containers as the operator. One pass
# makes the scan directory theirs again, using an image that is already here.
fix_perms() { # dir
  docker run --rm --network none --user 0 --entrypoint sh \
    -v "$1":/fix "$IMAGE_REPORT" \
    -c "chown -R $(id -u):$(id -g) /fix 2>/dev/null; chmod -R u+rwX /fix 2>/dev/null" \
    >/dev/null 2>&1 || true
}

# ------------------------------------------------------------- Claude -------
# Two roles, two containers of the same image, with different mounts:
#
#   review   an analyst of what the scan captured, run before aggregation. It
#            reads raw/ read-only and writes findings/claude-review.json. It has
#            no way to reach the target: no probe, no request, only files.
#   triage   a second pair of eyes, run after the first aggregation. It sees
#            report-full.html read-only and a scratch directory to write its
#            answer to - not raw/, not findings.json.
#
# Neither sees other scans or the host. Credentials come from the operator's
# environment and are passed by name, never read from config.

triage_digest() {
  local f="$DK_ROOT/triage/triage.py"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | cut -d' ' -f1
  else
    sha256sum "$f" | cut -d' ' -f1
  fi
}

# Build the Claude image if it is missing or was baked from a different triage.py.
ensure_triage_image() {
  local want built plat=""
  want="$(triage_digest)"
  built="$(docker image inspect --format '{{index .Config.Labels "kit.triage.sha256"}}' \
           "$IMAGE_TRIAGE" 2>/dev/null)"
  if docker image inspect "$IMAGE_TRIAGE" >/dev/null 2>&1 && [ -n "$want" ] \
     && [ "$built" = "$want" ]; then
    return 0
  fi
  log "building $IMAGE_TRIAGE (Claude Code ${DK_CLAUDE_VERSION:-latest}) ..."
  [ -n "${DK_PLATFORM:-}" ] && plat="--platform $DK_PLATFORM"
  # shellcheck disable=SC2086
  if docker build -q $plat --label "kit.triage.sha256=$want" \
       --build-arg "CLAUDE_CODE_VERSION=${DK_CLAUDE_VERSION:-latest}" \
       -t "$IMAGE_TRIAGE" -f "$DK_ROOT/triage/Dockerfile" "$DK_ROOT/triage" >/dev/null 2>&1; then
    return 0
  fi
  if docker image inspect "$IMAGE_TRIAGE" >/dev/null 2>&1; then
    warn "could not rebuild $IMAGE_TRIAGE - using the previously built one"
    return 0
  fi
  return 1
}

# "required: A B" / "optional: C D" - the environment variables a backend needs.
claude_backend_vars() { # backend
  case "$1" in
    subscription) echo "required: CLAUDE_CODE_OAUTH_TOKEN"; echo "optional:" ;;
    api)          echo "required: ANTHROPIC_API_KEY"; echo "optional: ANTHROPIC_BASE_URL" ;;
    bedrock)      echo "required: AWS_REGION"
                  echo "optional: AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_BEARER_TOKEN_BEDROCK ANTHROPIC_BEDROCK_BASE_URL" ;;
    vertex)       echo "required: ANTHROPIC_VERTEX_PROJECT_ID CLOUD_ML_REGION GOOGLE_APPLICATION_CREDENTIALS"
                  echo "optional: ANTHROPIC_VERTEX_BASE_URL" ;;
    *)            return 1 ;;
  esac
}

claude_provider() {
  case "${DK_CLAUDE_BACKEND:-subscription}" in
    subscription|api) echo "Anthropic" ;; bedrock) echo "AWS Bedrock" ;; vertex) echo "Google Vertex AI" ;;
  esac
}

# Is Claude usable? Prints the reason and returns 1 if not.
claude_preflight() {
  local backend="${DK_CLAUDE_BACKEND:-subscription}" req v
  claude_backend_vars "$backend" >/dev/null 2>&1 || {
    err "DK_CLAUDE_BACKEND must be one of: subscription api bedrock vertex"; return 1; }
  req="$(claude_backend_vars "$backend" | sed -n 's/^required: *//p')"
  for v in $req; do
    eval "[ -n \"\${$v:-}\" ]" || {
      err "backend '$backend' needs $v in the environment (credentials are never read from config)"
      return 1; }
  done
  if [ "$backend" = "bedrock" ] && [ -z "${AWS_BEARER_TOKEN_BEDROCK:-}" ] \
     && { [ -z "${AWS_ACCESS_KEY_ID:-}" ] || [ -z "${AWS_SECRET_ACCESS_KEY:-}" ]; }; then
    err "backend 'bedrock' needs AWS_BEARER_TOKEN_BEDROCK, or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"
    return 1
  fi
  if [ "$backend" = "vertex" ] && [ ! -f "${GOOGLE_APPLICATION_CREDENTIALS:-}" ]; then
    err "GOOGLE_APPLICATION_CREDENTIALS does not name a file: ${GOOGLE_APPLICATION_CREDENTIALS:-}"
    return 1
  fi
  if { [ "$backend" = "bedrock" ] || [ "$backend" = "vertex" ]; } && [ -z "${DK_CLAUDE_MODEL:-}" ]; then
    warn "set DK_CLAUDE_MODEL to the model id enabled in your $backend account"
  fi
  return 0
}

# Wall-clock limit for a foreground command; $1 seconds, $2 container to remove.
run_with_timeout() {
  local secs="$1" cname="$2" rc=0 pid wd
  shift 2
  "$@" & pid=$!
  (
    waited=0
    while [ "$waited" -lt "$secs" ]; do
      kill -0 "$pid" 2>/dev/null || exit 0
      sleep 2; waited=$((waited + 2))
    done
    docker rm -f "$cname" >/dev/null 2>&1
    kill -TERM "$pid" 2>/dev/null
  ) & wd=$!
  wait "$pid" || rc=$?
  kill -TERM "$wd" 2>/dev/null
  wait "$wd" 2>/dev/null || true
  return "$rc"
}

# Run one Claude container. $1 = review|triage, $2 = scan directory. Returns 0
# when its output file was written, 3 when the backend was unusable, non-zero
# otherwise; the caller decides whether that is fatal.
claude_run() {
  local mode="$1" sdir="$2" out_name scratch="" backend="${DK_CLAUDE_BACKEND:-subscription}"
  local cname="dastkit-claude-$mode-$$" v kv timeout_s dest rc
  case "$mode" in
    review) out_name="claude-review.json"; timeout_s="${DK_CLAUDE_REVIEW_TIMEOUT:-3600}" ;;
    triage) out_name="triage.json";        timeout_s="${DK_TRIAGE_TIMEOUT:-3600}" ;;
    *) err "unknown Claude mode: $mode"; return 1 ;;
  esac
  claude_preflight || return 1
  ensure_triage_image || { err "could not build the Claude image"; return 1; }

  local -a args=(run --rm --name "$cname"
    --network "${DK_CLAUDE_NETWORK:-bridge}"
    --read-only
    --security-opt no-new-privileges --cap-drop ALL
    --memory "${DK_MEMORY:-2g}" --cpus "${DK_CPUS:-2}" --pids-limit "${DK_PIDS:-512}"
    --tmpfs "/tmp:rw,noexec,nosuid,size=2g"
    --user "$(id -u):$(id -g)"
    -e HOME=/tmp -e XDG_CACHE_HOME=/tmp/cache)
  [ -n "${DK_PLATFORM:-}" ] && args+=(--platform "$DK_PLATFORM")

  mkdir -p "$sdir/findings"
  fix_perms "$sdir"
  if [ "$mode" = "review" ]; then
    # What the scan captured, read-only: this is the role that may read raw output.
    [ -d "$sdir/raw" ] || { err "no raw output in $sdir to review"; return 1; }
    args+=(-v "$sdir/raw:/data:ro" -v "$sdir/findings:/out/findings:rw")
  else
    # Only the finished report, and somewhere to put the answer. Not raw/, not
    # findings.json.
    [ -f "$sdir/report-full.html" ] || { err "triage reads report-full.html, and $sdir has none"; return 1; }
    scratch="$(mktemp -d "${TMPDIR:-/tmp}/dastkit-triage.XXXXXX")" || return 1
    chmod 0777 "$scratch"
    args+=(-v "$sdir/report-full.html:/in/report-full.html:ro" -v "$scratch:/out/findings:rw")
  fi

  # Non-secret settings, by value. Credentials, by name only.
  for v in DK_CLAUDE_BACKEND DK_CLAUDE_MODEL DK_CLAUDE_CALL_TIMEOUT DK_CLAUDE_EXPOSURE \
           DK_CLAUDE_APP_CONTEXT DK_CLAUDE_REVIEW_GENERAL DK_CLAUDE_CHECKS \
           DK_CLAUDE_CUSTOM_CHECKS DK_CLAUDE_CHECK_SEVERITY DK_TRIAGE_SEVERITIES \
           DK_TRIAGE_MAX_FINDINGS DK_TRIAGE_BATCH_SIZE; do
    eval "args+=(-e \"$v=\${$v:-}\")"
  done
  for kv in $(claude_backend_vars "$backend" | sed 's/^[a-z]*: *//'); do
    eval "[ -n \"\${$kv:-}\" ]" && args+=(-e "$kv")
  done
  case "$backend" in
    bedrock) args+=(-e CLAUDE_CODE_USE_BEDROCK=1) ;;
    vertex)  args+=(-e CLAUDE_CODE_USE_VERTEX=1
                    -v "$GOOGLE_APPLICATION_CREDENTIALS:/run/gcp-credentials.json:ro"
                    -e GOOGLE_APPLICATION_CREDENTIALS=/run/gcp-credentials.json) ;;
  esac
  args+=("$IMAGE_TRIAGE" "$mode" --results /out --data /data --report /in/report-full.html)

  [ "${DK_DEBUG:-0}" = "1" ] && log "docker ${args[*]}"
  dest="$sdir/findings/$out_name"
  rm -f "$dest"
  run_with_timeout "$timeout_s" "$cname" docker "${args[@]}"
  rc=$?
  docker rm -f "$cname" >/dev/null 2>&1
  if [ -n "$scratch" ]; then
    [ -f "$scratch/$out_name" ] && cp "$scratch/$out_name" "$dest"
    rm -rf "$scratch"
  fi
  # Exit 3: the backend was unusable and nothing came back. The file holds only
  # errors, and must not be applied by a later `dastkit report`.
  if [ "$rc" = "3" ]; then
    rm -f "$dest"
    return 3
  fi
  [ -f "$dest" ] || return "${rc:-1}"
  return 0
}

# Claude as a review tool. Does not rewrite the reports: the caller aggregates next.
run_claude_review() { # sdir
  local sdir="$1"
  banner "Claude review (${DK_CLAUDE_BACKEND:-subscription}, captured output only, read-only)"
  warn "the scan's raw tool output - which may hold response bodies, tokens and personal data - leaves this machine for $(claude_provider)"
  if ! claude_run review "$sdir"; then
    warn "Claude review did not complete - the reports carry no findings from it"
    return 1
  fi
  ok "Claude review: $sdir/findings/claude-review.json"
}

# Claude as triage. The caller aggregates again so the reports carry the result;
# a failure leaves the first-pass reports in place: complete, just unannotated.
run_claude_triage() { # sdir
  local sdir="$1"
  banner "Claude triage (${DK_CLAUDE_BACKEND:-subscription}, report-full.html only, ${DK_TRIAGE_SEVERITIES:-critical high})"
  warn "report-full.html, with the evidence it quotes, leaves this machine for $(claude_provider)"
  if [ ! -f "$sdir/report-full.html" ]; then
    warn "triage reads report-full.html and $sdir has none (DK_REPORT_FULL=0?) - skipping"
    return 1
  fi
  if ! claude_run triage "$sdir"; then
    warn "triage did not complete - the reports carry no verdicts or fix plan"
    return 1
  fi
  ok "Claude triage: $sdir/findings/triage.json"
}

# Everything that turns a finished scan's raw output into its report set,
# including the two optional Claude roles. rc 2 is the --fail-on gate.
build_reports() { # sdir
  local sdir="$1" rc=0 review_rc=0 triage_rc=0 scope
  scope="$(grep '^SCOPE=' "$sdir/meta.env" 2>/dev/null | cut -d= -f2- | tr -d '"')"
  # A recon run finds hosts, not weaknesses: there is nothing for Claude to judge.
  if [ "$scope" != "recon" ] && [ "${DK_CLAUDE_REVIEW:-0}" = "1" ]; then
    run_claude_review "$sdir" || review_rc=$?
  fi
  run_report "$sdir" >> "$LOGS_DIR/report-$(scan_id "$sdir").log" 2>&1 || rc=$?
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then return "$rc"; fi
  if [ "$scope" != "recon" ] && [ "${DK_TRIAGE:-0}" = "1" ]; then
    if run_claude_triage "$sdir"; then
      run_report "$sdir" >> "$LOGS_DIR/report-$(scan_id "$sdir").log" 2>&1 || rc=$?
      [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ] && return "$rc"
    else
      triage_rc=$?
    fi
  fi
  fix_perms "$sdir"
  [ "$review_rc" != "0" ] && [ "${DK_CLAUDE_REVIEW_REQUIRED:-0}" = "1" ] && return 4
  [ "$triage_rc" != "0" ] && [ "${DK_TRIAGE_REQUIRED:-0}" = "1" ] && return 4
  return "$rc"
}

print_report_paths() { # sdir
  local sdir="$1" base="$1"
  ok "report:    $base/report.html"
  log "printable: $base/report-printable.html"
  [ -f "$sdir/report-full.html" ] && log "full:      $base/report-full.html"
  [ -f "$sdir/report-triaged.html" ] && log "triaged:   $base/report-triaged.html"
  log "data:      $base/findings/ (findings.json, summary.md, dastkit.sarif)"
}

finish_scan() { # sdir
  local sdir="$1"
  printf 'FINISHED="%s"\n' "$(date '+%Y-%m-%d %H:%M:%S')" >> "$sdir/meta.env"
  echo ""
  summary "$sdir"
  log "building the report set ..."
  local rc=0
  : > "$LOGS_DIR/report-$(scan_id "$sdir").log"
  build_reports "$sdir" || rc=$?
  # Exit 2 is the --fail-on gate tripping. The report was written and is the
  # whole point of the run, so it is published and the gate is passed up to the
  # caller's exit code; treating it as a failed report would throw the findings
  # away at exactly the moment they matter most.
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ] || [ "$rc" -eq 4 ]; then
    print_report_paths "$sdir"
  else
    warn "report generation failed (see $LOGS_DIR/report-$(scan_id "$sdir").log)"
    tail -n 5 "$LOGS_DIR/report-$(scan_id "$sdir").log" 2>/dev/null | sed 's/^/  /'
  fi
  ok "scan finished: $(scan_id "$sdir")"
  if [ "$rc" -eq 2 ]; then
    warn "the --fail-on gate tripped: a finding at or above $DK_FAIL_ON survived"
  fi
  [ "$rc" -eq 4 ] && warn "a Claude step that was marked required did not complete"
  return "$rc"
}

run_loop() { # sdir  - run the pending tasks, then finish (report) the run
  run_tasks "$1" || return $?
  finish_scan "$1"
}

run_tasks() { # sdir  - run the pending tasks only; 10 = paused
  local sdir="$1"
  CUR_SDIR="$sdir"
  SI="$(scan_id "$sdir")"
  PAUSE_FLAG="$sdir/paused"
  [ -f "$PAUSE_FLAG" ] && rm -f "$PAUSE_FLAG"
  trap on_signal INT TERM
  local line id group tool host toolfile args logf rc
  local first_task=1
  while :; do
    line="$(awk -F'\t' '$2=="pending"{print; exit}' "$sdir/tasks.tsv" 2>/dev/null)"
    [ -n "$line" ] || break
    if [ -f "$PAUSE_FLAG" ]; then
      warn "paused. resume with: $0 resume $SI"
      trap - INT TERM
      return 10
    fi
    # Throttle: a gap between tasks, not just within one, since a WAF/IPS can
    # rate-limit on the whole scan's request burst rather than any one tool's.
    if [ "$first_task" -eq 0 ] && [ "${TASK_DELAY:-0}" != "0" ]; then
      log "throttle: waiting ${TASK_DELAY}s before the next task"
      sleep "$TASK_DELAY"
    fi
    first_task=0
    id="$(printf '%s' "$line" | cut -f1)"
    group="$(printf '%s' "$line" | cut -f3)"
    tool="$(printf '%s' "$line" | cut -f4)"
    host="$(printf '%s' "$line" | cut -f5)"
    toolfile="$(printf '%s' "$line" | cut -f6)"
    args="$(printf '%s' "$line" | cut -f7)"
    logf="$(printf '%s' "$line" | cut -f8)"
    set_task "$sdir" "$id" "running"
    CUR_TASK="$id"
    banner "task $id  [$group / $tool]  $host"
    rc=0
    # The plan recorded which file to run; load it and call its tool_run. A
    # plan that names a tool file which has since been deleted is a broken
    # scan, not a failed task, so it says so rather than counting as a finding
    # nobody made.
    if [ -f "$DK_ROOT/tools/$toolfile" ]; then
      load_tool_meta "$DK_ROOT/tools/$toolfile"
      tool_run "$sdir" "$host" "$logf" $args || rc=$?
    else
      err "tool file missing: tools/$toolfile (task $id cannot run)"
      rc=1
    fi
    CUR_TASK=""
    if [ "$rc" = "3" ]; then
      set_task "$sdir" "$id" "pending"
      touch "$PAUSE_FLAG"
      warn "scan paused at task $id. resume with: $0 resume $SI"
      trap - INT TERM
      return 10
    elif [ "$rc" = "5" ]; then
      set_task "$sdir" "$id" "skipped"
    elif [ "$rc" = "0" ]; then
      set_task "$sdir" "$id" "done"
    else
      set_task "$sdir" "$id" "failed"
      warn "task $id failed (log: $sdir/$logf)"
      if [ "${PAUSE_ON_FAIL:-0}" = "1" ]; then
        touch "$PAUSE_FLAG"
        warn "PAUSE_ON_FAIL=1 - scan paused. resume with: $0 resume $SI"
        trap - INT TERM
        return 10
      fi
    fi
  done
  trap - INT TERM
  return 0
}

# ------------------------------------------------------------- prompts ------
prompt_scope() {
  # NB: this function returns the chosen scope on stdout (captured via $(...)),
  # so every line of the menu/prompt must go to stderr or it gets swallowed
  # instead of shown - and the script appears to hang on read.
  echo "" >&2
  echo "Select the scope groups to scan (several allowed, comma separated):" >&2
  echo "  [1] web    http/https/api     tools: ZAP + Nuclei + Nikto + WhatWeb + wafw00f" >&2
  echo "  [2] email  smtp/imap/pop3     tools: Nmap NSE + testssl.sh + mailenum + swaks + checkdmarc" >&2
  echo "  [3] dns    records/subdomains tools: dnsrecon + subfinder + theHarvester + Nmap + dnsx + dnstwist" >&2
  printf 'Your choice (e.g. "1,2" or "web,email"): ' >&2
  local ans out="" n
  read -r ans || ans=""
  local -a parts=("$ans")
  for n in ${parts[@]+"${parts[@]}"}; do
    IFS=',' read -ra _sp <<< "$n"
    local p
    for p in ${_sp[@]+"${_sp[@]}"}; do
      p="$(printf '%s' "$p" | tr -d ' ' | tr 'A-Z' 'a-z')"
      case "$p" in
        1|web)   out="${out:+$out,}web" ;;
        2|email) out="${out:+$out,}email" ;;
        3|dns)   out="${out:+$out,}dns" ;;
        '') : ;;
        *) warn "unknown scope part: $p (ignored)" ;;
      esac
    done
  done
  [ -n "$out" ] || out="web"
  echo "$out"
}

# ------------------------------------------------------------- commands -----
cmd_init() {
  require_docker
  log "creating folder structure ..."
  mkdir -p "$CFG/web" "$CFG/email" "$CFG/dns" \
           "$TPL_DIR/nmap" "$TPL_DIR/testssl" "$TPL_DIR/pytools" "$TPL_DIR/theharvester" \
           "$TPL_DIR/webscan" \
           "$REPORTS_DIR" "$LOGS_DIR"
  load_config
  local ctx img dockerfile context lbl
  for ctx in nmap testssl pytools theharvester webscan report; do
    case "$ctx" in
      nmap)         img="$IMAGE_NMAP" ;;
      testssl)      img="$IMAGE_TESTSSL" ;;
      pytools)      img="$IMAGE_PYTOOLS" ;;
      theharvester) img="$IMAGE_THEHARVESTER" ;;
      webscan)      img="$IMAGE_WEBSCAN" ;;
      report)       img="$IMAGE_REPORT" ;;
    esac
    # The aggregator is built from report/, because its Dockerfile lives beside
    # aggregate.py: the two are one shared artefact, identical in both toolkits.
    if [ "$ctx" = "report" ]; then
      dockerfile="$DK_ROOT/report/Dockerfile"; context="$DK_ROOT/report"
    else
      dockerfile="$TPL_DIR/$ctx/Dockerfile"; context="$TPL_DIR/$ctx"
    fi
    log "building $img ..."
    # The aggregator is stamped with the digest of the aggregate.py it baked in,
    # so a later scan can tell a current image from a stale one.
    lbl=""
    [ "$ctx" = "report" ] && lbl="kit.engine.sha256=$(engine_digest)"
    if docker build -q ${lbl:+--label "$lbl"} -t "$img" \
         -f "$dockerfile" "$context" >/dev/null 2>&1; then
      ok "built $img"
    else
      err "build failed for $img (see $dockerfile)"
    fi
  done
  # The Claude image is only worth building where review or triage is switched on.
  if [ "${DK_TRIAGE:-0}" = "1" ] || [ "${DK_CLAUDE_REVIEW:-0}" = "1" ]; then
    if ensure_triage_image; then ok "built $IMAGE_TRIAGE"; else err "build failed for $IMAGE_TRIAGE (see triage/Dockerfile)"; fi
  fi
  for img in "$IMAGE_ZAP" "$IMAGE_NUCLEI" "$IMAGE_SUBFINDER" "$IMAGE_DNSX"; do
    if docker image inspect "$img" >/dev/null 2>&1; then
      ok "present: $img"
    else
      log "pulling $img ..."
      if docker pull -q "$img" >/dev/null 2>&1; then
        ok "pulled $img"
      else
        err "pull failed: $img"
      fi
    fi
  done
  verify_tools
  echo ""
  ok "init complete - ready to scan:  $0 scan <IP|domain>"
}

verify_tools() {
  log "verifying tool versions ..."
  local out
  out="$(docker run --rm "$IMAGE_NMAP" --version 2>/dev/null | head -n1)"
  printf '  %-30s %s\n' "$IMAGE_NMAP" "${out:-?}"
  out="$(docker run --rm "$IMAGE_TESTSSL" --version 2>/dev/null | grep -i 'testssl.sh' | head -n1)"
  printf '  %-30s %s\n' "$IMAGE_TESTSSL" "${out:-?}"
  out="$(docker run --rm "$IMAGE_PYTOOLS" sh -c "dnsrecon -h >/dev/null 2>&1 && echo dnsrecon-ok" 2>/dev/null | tail -n1)"
  printf '  %-30s %s\n' "$IMAGE_PYTOOLS" "${out:-?}"
  out="$(docker run --rm "$IMAGE_THEHARVESTER" sh -c "theHarvester -h 2>&1 | grep -i 'theHarvester [0-9]' | head -n1" 2>/dev/null)"
  printf '  %-30s %s\n' "$IMAGE_THEHARVESTER" "${out:-?}"
  out="$(docker run --rm "$IMAGE_WEBSCAN" sh -c "nikto -Version 2>/dev/null | grep -i 'Nikto' | head -n1; whatweb --version 2>/dev/null | head -n1" 2>/dev/null | tr '\n' ' ')"
  printf '  %-30s %s\n' "$IMAGE_WEBSCAN" "${out:-?}"
  out="$(docker run --rm "$IMAGE_PYTOOLS" sh -c "checkdmarc --version 2>&1 | head -n1; dnstwist --version 2>&1 | head -n1" 2>/dev/null | tr '\n' ' ')"
  printf '  %-30s %s\n' "pytools (checkdmarc/dnstwist)" "${out:-?}"
  out="$(docker run --rm "$IMAGE_DNSX" -version 2>&1 | grep -i 'Current Version' | head -n1)"
  printf '  %-30s %s\n' "$IMAGE_DNSX" "${out:-?}"
  out="$(docker run --rm "$IMAGE_NUCLEI" -version 2>&1 | grep -i 'Engine Version' | head -n1)"
  printf '  %-30s %s\n' "$IMAGE_NUCLEI" "${out:-?}"
  out="$(docker run --rm "$IMAGE_SUBFINDER" -version 2>&1 | grep -i 'Current Version' | head -n1)"
  printf '  %-30s %s\n' "$IMAGE_SUBFINDER" "${out:-?}"
  out="$(docker run --rm "$IMAGE_ZAP" sh -c "ls /zap/zap-*.jar 2>/dev/null | head -n1" 2>/dev/null)"
  printf '  %-30s %s\n' "$IMAGE_ZAP" "${out:-?}"
  out="$(docker run --rm --entrypoint python3 "$IMAGE_REPORT" -c 'print("python", __import__("sys").version.split()[0])' 2>/dev/null)"
  printf '  %-30s %s\n' "$IMAGE_REPORT" "${out:-?}"
}

cmd_scan() {
  local target="" scope="" hosts_extra="" domain="" auto=0 flag_throttle=0
  local flag_sev="" flag_full="" flag_review="" flag_triage=""
  DK_NETWORK="${DK_NETWORK:-}"; DK_FAIL_ON="${DK_FAIL_ON:-none}"
  DK_MIN_CONFIDENCE="${DK_MIN_CONFIDENCE:-0}"; DK_DEBUG="${DK_DEBUG:-0}"
  while [ $# -gt 0 ]; do
    case "$1" in
      --scope)    shift; scope="${1:-}" ;;
      --hosts)    shift; hosts_extra="${1:-}" ;;
      --domain)   shift; domain="${1:-}" ;;
      --api-spec) shift; API_SPEC="${1:-}" ;;
      --auto)     auto=1 ;;
      --network)  shift; DK_NETWORK="${1:-}" ;;
      --fail-on)  shift; DK_FAIL_ON="${1:-none}" ;;
      --min-confidence) shift; DK_MIN_CONFIDENCE="${1:-0}" ;;
      --throttle) flag_throttle=1 ;;
      -s|--severity) shift; flag_sev="${1:-}" ;;
      --no-full-report) flag_full=0 ;;
      --claude-review)    flag_review=1 ;;
      --no-claude-review) flag_review=0 ;;
      --triage)           flag_triage=1 ;;
      --no-triage)        flag_triage=0 ;;
      --debug)    DK_DEBUG=1 ;;
      -h|--help)  usage; return 0 ;;
      -*)         die "unknown option: $1 (see: $0 help)" ;;
      *)          [ -z "$target" ] || die "only one target allowed"; target="$1" ;;
    esac
    shift
  done
  [ -n "$target" ] || die "usage: $0 scan <IP|domain> [--scope web,email,dns] [--hosts \"h1 h2\"] [--domain d] [--api-spec spec.json] [--auto] [--throttle] [--severity list] [--triage] [--claude-review]"
  validate_target "$target" || die "invalid target: $target (expected an IP address or domain)"
  require_docker
  # Flags outrank the config files, so anything set on the command line is
  # re-applied after load_config has run.
  local flag_network="$DK_NETWORK" flag_fail="$DK_FAIL_ON" flag_conf="$DK_MIN_CONFIDENCE"
  local flag_debug="$DK_DEBUG"
  load_config
  [ -n "$flag_network" ] && DK_NETWORK="$flag_network"
  [ "$flag_fail" != "none" ] && DK_FAIL_ON="$flag_fail"
  [ "$flag_conf" != "0" ] && DK_MIN_CONFIDENCE="$flag_conf"
  [ "$flag_debug" = "1" ] && DK_DEBUG=1
  [ -n "$flag_sev" ]    && DK_REPORT_SEVERITIES="$flag_sev"
  [ -n "$flag_full" ]   && DK_REPORT_FULL="$flag_full"
  [ -n "$flag_review" ] && DK_CLAUDE_REVIEW="$flag_review"
  [ -n "$flag_triage" ] && DK_TRIAGE="$flag_triage"
  # Triage reads report-full.html and nothing else, so it needs it.
  if [ "${DK_TRIAGE:-0}" = "1" ] && [ "${DK_REPORT_FULL:-1}" != "1" ]; then
    warn "triage reads report-full.html - writing it although DK_REPORT_FULL=0"
    DK_REPORT_FULL=1
  fi
  # THROTTLE=1 in dastkit.conf already applied the profile inside load_config;
  # only re-apply here if --throttle asked for it and the config didn't.
  [ "$flag_throttle" = "1" ] && [ "${THROTTLE:-0}" != "1" ] && { THROTTLE=1; apply_throttle_profile; }
  check_gate_and_severities
  if [ "${DK_TRIAGE:-0}" = "1" ] || [ "${DK_CLAUDE_REVIEW:-0}" = "1" ]; then
    claude_preflight || die "Claude is switched on but not usable - fix the above, or pass --no-triage / --no-claude-review"
  fi
  require_images_all

  local sdir="" isip=0
  is_ip "$target" && isip=1
  if [ $isip -eq 0 ]; then
    [ -n "$domain" ] || domain="$target"
  fi

  if [ -z "$scope" ]; then
    if [ $auto -eq 1 ]; then
      scope="web,email,dns"
      log "non-interactive (--auto): using default scope: $scope"
    else
      scope="$(prompt_scope)"
    fi
  fi
  validate_scope "$scope" || die "invalid scope: $scope (expected a subset of: web,email,dns)"
  scope="$SCOPE_NORM"

  local hosts="$target"

  # ---- domain recon suggestion (user decides) ----
  if [ -n "$domain" ] && [ $auto -eq 0 ]; then
    echo ""
    banner "Domain recon (recommended)"
    log "The target is a domain. Running domain recon first (passive subdomain/"
    log "asset discovery with subfinder + theHarvester + dnsrecon) is recommended,"
    log "so the scan covers the wider attack surface - not just one hostname."
    echo ""
    if yn "Run domain recon now and review discovered hosts before scanning? [Y/n] " y; then
      # Recon is the first phase of this run, not a run of its own: same
      # directory, one report at the end covering both phases.
      sdir="$(new_run_dir "$target")"
      init_scan_dir "$sdir" "$target" "$domain" "$target" "recon"
      build_recon_plan "$sdir" "$domain"
      show_plan "$sdir"
      run_tasks "$sdir" || { warn "recon left paused. resume with: $0 resume $(scan_id "$sdir")  (finishes the recon phase only)"; return 10; }
      local rsdir="$sdir" rhosts n_hosts
      rhosts="$(collect_recon_hosts "$rsdir" "$domain")"
      n_hosts="$(printf '%s\n' "$rhosts" | grep -c . || true)"
      if [ -n "$rhosts" ]; then
        echo ""
        log "Discovered hosts (showing up to $RECON_MAX_HOSTS):"
        printf '%s\n' "$rhosts" | head -n "$RECON_MAX_HOSTS" | sed 's/^/  /'
        if [ "${n_hosts:-0}" -gt "$RECON_MAX_HOSTS" ]; then
          log "  ... and $((n_hosts - RECON_MAX_HOSTS)) more (full list: $rsdir/raw/)"
        fi
        echo ""
        if yn "Widen the scan scope to include these hosts? (up to $RECON_MAX_HOSTS) [y/N] " n; then
          hosts="$target $(printf '%s\n' "$rhosts" | head -n "$RECON_MAX_HOSTS" | tr '\n' ' ')"
          ok "scope widened: $(echo $hosts | wc -w | tr -d ' ') hosts"
        fi
      else
        log "recon found no additional hosts - keeping single target."
      fi
    fi
  elif [ -n "$domain" ] && [ $auto -eq 1 ]; then
    log "non-interactive (--auto): skipping recon (run '$0 recon $target' first to widen scope)"
  fi

  # ---- extra hosts (e.g. from a previous recon) ----
  if [ -n "$hosts_extra" ]; then
    hosts="$hosts $hosts_extra"
  fi
  hosts="$(echo $hosts | tr ' ' '\n' | awk 'NF && !seen[$0]++' | tr '\n' ' ')"

  # ---- IP target + dns scope: ask for a domain (zone/subdomain tests) ----
  case "$scope" in
    *dns*)
      if [ -z "$domain" ] && [ $auto -eq 0 ]; then
        echo ""
        log "DNS scope selected, but the target is an IP."
        printf 'Enter a domain for zone/subdomain tests [Enter to skip - reverse lookup only]: '
        local d
        read -r d || d=""
        d="$(echo "$d" | tr -d ' ')"
        [ -n "$d" ] && domain="$d"
      fi
      ;;
  esac

  # ---- plan + confirm ----
  local sid
  if [ -z "$sdir" ]; then
    sdir="$(new_run_dir "$target")"
    init_scan_dir "$sdir" "$target" "$domain" "$hosts" "$scope"
  else
    # The recon phase already created this run; record the scan that follows it.
    set_meta "$sdir" HOSTS "$hosts"; set_meta "$sdir" SCOPE "$scope"; set_meta "$sdir" DOMAIN "$domain"
  fi
  sid="$(scan_id "$sdir")"
  build_plan "$sdir" "$target" "$domain" "$hosts" "$scope"
  show_plan "$sdir"
  if [ $auto -eq 0 ]; then
    if ! yn "Start scan '$sid'? [Y/n] " y; then
      if [ -n "$(awk -F'\t' '$2!="pending"' "$sdir/tasks.tsv")" ]; then
        # Recon already ran and has output worth a report; the scan is what is dropped.
        awk -F'\t' '$2!="pending"' "$sdir/tasks.tsv" > "$sdir/tasks.tsv.new" && mv "$sdir/tasks.tsv.new" "$sdir/tasks.tsv"
        log "scan not started - reporting the recon phase only."
        finish_scan "$sdir"; return $?
      fi
      discard_run_dir "$sdir"
      log "aborted - nothing started."
      return 1
    fi
  fi
  run_loop "$sdir"
  local rc=$?
  [ $rc -eq 10 ] && warn "scan left paused. resume with: $0 resume $sid"
  return $rc
}

cmd_recon() {
  local target="" domain=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --domain) shift; domain="${1:-}" ;;
      -h|--help) usage; return 0 ;;
      -*) die "unknown option: $1" ;;
      *) [ -z "$target" ] || die "only one target allowed"; target="$1" ;;
    esac
    shift
  done
  [ -n "$target" ] || die "usage: $0 recon <IP|domain> [--domain d]"
  validate_target "$target" || die "invalid target: $target"
  require_docker
  load_config
  require_images_all
  is_ip "$target" || domain="${domain:-$target}"
  [ -n "$domain" ] || die "target is an IP - recon needs a domain: --domain example.com"

  local sid sdir
  sdir="$(new_run_dir "$target")"
  sid="$(scan_id "$sdir")"
  init_scan_dir "$sdir" "$target" "$domain" "$target" "recon"
  build_recon_plan "$sdir" "$domain"
  show_plan "$sdir"
  yn "Start recon '$sid'? [Y/n] " y || { discard_run_dir "$sdir"; log "aborted."; return 1; }
  run_loop "$sdir"
  local rc=$?
  [ $rc -eq 10 ] && { warn "recon left paused. resume with: $0 resume $sid"; return 10; }

  local hosts n
  hosts="$(collect_recon_hosts "$sdir" "$domain")"
  n="$(printf '%s\n' "$hosts" | grep -c . || true)"
  echo ""
  banner "Recon results: $n additional host(s)"
  if [ -n "$hosts" ]; then
    printf '%s\n' "$hosts" | sed 's/^/  /'
  fi
  [ -n "$hosts" ] && printf '%s\n' "$hosts" > "$sdir/hosts.txt"
  echo ""
  if [ -n "$hosts" ]; then
    log "To scan the widened scope:"
    echo "  $0 scan $target --scope web --hosts \"$(printf '%s\n' "$hosts" | head -n "$RECON_MAX_HOSTS" | tr '\n' ' ')\""
    echo ""
    log "Wider scope with more groups (add dns/email as needed)."
  else
    log "no additional hosts discovered - scan the target directly."
  fi
  return 0
}

cmd_pause() {
  local sdir
  sdir="$(resolve_scan "${1:-}")" || return 1
  [ -f "$sdir/tasks.tsv" ] || die "not a scan dir: $sdir"
  touch "$sdir/paused"
  log "pause flag set for $(scan_id "$sdir")."
  log "A running scan stops the current container and exits between tasks;"
  log "you can also press Ctrl+C in its terminal for an immediate pause."
  log "Resume with:  $0 resume $(scan_id "$sdir")"
}

cmd_resume() {
  local sdir
  sdir="$(resolve_scan "${1:-}")" || return 1
  require_docker
  load_config
  require_images_all
  local pending running
  pending="$(count_tasks "$sdir" pending)"
  running="$(count_tasks "$sdir" running)"
  if [ "$pending" -eq 0 ] && [ "$running" -eq 0 ]; then
    log "nothing to resume - scan already finished (run: $0 report $(scan_id "$sdir"))"
    return 0
  fi
  # a task interrupted mid-flight is requeued
  local tmp
  tmp="$(mktemp)"
  awk -F'\t' -v OFS='\t' '$2=="running"{$2="pending"}1' "$sdir/tasks.tsv" > "$tmp" && mv "$tmp" "$sdir/tasks.tsv"
  log "resuming $(scan_id "$sdir") ..."
  run_loop "$sdir"
  local rc=$?
  [ $rc -eq 10 ] && warn "left paused again. resume with: $0 resume $(scan_id "$sdir")"
  return $rc
}

cmd_status() {
  local sdir
  sdir="$(resolve_scan "${1:-}")" || return 1
  echo ""
  sed -n 's/^/  /p' "$sdir/meta.env" 2>/dev/null
  [ -f "$sdir/paused" ] && printf '  %sPAUSED%s\n' "$C_Y" "$C_N"
  echo ""
  summary "$sdir"
  echo ""
  printf '  %-6s %-7s %-14s %-24s %-8s %s\n' "ID" "SCOPE" "TOOL" "HOST" "STATUS" "LOG"
  local line
  while IFS= read -r line; do
    printf '  %s\n' "$(printf '%s' "$line" | awk -F'\t' '{printf "%-6s %-7s %-14s %-24s %-8s %s", $1, $3, $4, $5, $2, $8}')"
  done < "$sdir/tasks.tsv"
  local lastlog
  lastlog="$(awk -F'\t' '$2=="done"||$2=="failed"{print $8}' "$sdir/tasks.tsv" | tail -n1)"
  if [ -n "$lastlog" ] && [ -f "$sdir/$lastlog" ]; then
    echo ""
    log "last log ($lastlog) - tail:"
    tail -n 8 "$sdir/$lastlog" | sed 's/^/  /'
  fi
  echo ""
}

cmd_report() {
  local arg="" cli_sev="" cli_full="" sdir rc=0 claude_only="${DK_CLAUDE_LOCATE_ONLY:-}"
  while [ $# -gt 0 ]; do
    case "$1" in
      -s|--severity)    shift; cli_sev="${1:-}" ;;
      --no-full-report) cli_full=0 ;;
      -*)               die "unknown option: $1" ;;
      *)                arg="$1" ;;
    esac
    shift
  done
  sdir="$(resolve_scan "$arg")" || return 1
  require_docker
  load_config
  [ -n "$cli_sev" ]  && DK_REPORT_SEVERITIES="$cli_sev"
  [ -n "$cli_full" ] && DK_REPORT_FULL="$cli_full"
  check_gate_and_severities
  ensure_report_image \
    || die "the aggregator image is missing and could not be built - run: $0 init"

  if [ -n "$claude_only" ]; then
    [ -d "$sdir/raw" ] || die "no raw output in $sdir"
    : > "$LOGS_DIR/report-$(scan_id "$sdir").log"
    # The first pass writes report-full.html, which triage reads.
    [ "$claude_only" = "triage" ] && [ ! -f "$sdir/report-full.html" ] && {
      DK_REPORT_FULL=1; run_report "$sdir" >> "$LOGS_DIR/report-$(scan_id "$sdir").log" 2>&1 || true; }
    run_claude_"$claude_only" "$sdir" || return 1
    run_report "$sdir" >> "$LOGS_DIR/report-$(scan_id "$sdir").log" 2>&1 || rc=$?
    [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ] && die "report generation failed (scan dir: $sdir)"
    fix_perms "$sdir"
    print_report_paths "$sdir"
    return "$rc"
  fi

  log "building the report set for $(scan_id "$sdir") ..."
  run_report "$sdir" || rc=$?
  # rc 2 is the --fail-on gate tripping, not a failure to produce the report.
  [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ] && die "report generation failed (scan dir: $sdir)"
  fix_perms "$sdir"
  print_report_paths "$sdir"
  return "$rc"
}

# `triage` and `review` run one Claude role on an existing scan, then rewrite its
# reports. They are `report` with the role switched on.
cmd_triage() { DK_CLAUDE_LOCATE_ONLY=triage cmd_report "$@"; }
cmd_review() { DK_CLAUDE_LOCATE_ONLY=review cmd_report "$@"; }

cmd_list() {
  local d found=0
  echo ""
  printf '  %-46s %-12s %-16s %s\n' "RUN (target/timestamp)" "TARGET" "SCOPE" "PROGRESS"
  for d in $(ls -1dt "$REPORTS_DIR"/*/*/ 2>/dev/null); do
    d="${d%/}"
    if [ -L "$d" ] || ! is_run_dir "$d"; then continue; fi
    found=1
    local name target scope pr total
    name="$(basename "$(dirname "$d")")/$(basename "$d")"
    target="$(grep '^TARGET=' "$d/meta.env" 2>/dev/null | cut -d= -f2 | tr -d '"')"
    scope="$(grep '^SCOPE=' "$d/meta.env" 2>/dev/null | cut -d= -f2 | tr -d '"')"
    total="$(wc -l < "$d/tasks.tsv" 2>/dev/null | tr -d ' ')"
    pr="$(count_tasks "$d" done)/${total:-0} done"
    [ -f "$d/paused" ] && pr="$pr  (PAUSED)"
    printf '  %-46s %-12s %-16s %s\n' "$name" "${target:0:12}" "${scope:0:16}" "$pr"
  done
  [ $found -eq 1 ] || log "no scans yet. Start one:  $0 scan <IP|domain>"
  echo ""
}

cmd_clean() {
  local all=0 name=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --all) all=1 ;;
      *)     name="$1" ;;
    esac
    shift
  done
  require_docker
  local pat ids
  if [ -n "$name" ]; then pat="dk-${name//\//-}-"; else pat="dk-"; fi
  ids="$(docker ps -a --format '{{.Names}}' 2>/dev/null | grep "^$pat" || true)"
  if [ -n "$ids" ]; then
    log "removing containers:"
    echo "$ids" | sed 's/^/  /'
    echo "$ids" | xargs docker rm -f >/dev/null 2>&1 || true
  else
    log "no dastkit containers to remove."
  fi
  if [ $all -eq 1 ] && [ -n "$name" ]; then
    case "$name" in
      */*) discard_run_dir "$(resolve_scan "$name")" || return 1; log "removed run $name" ;;
      *)   rm -rf "$REPORTS_DIR/$(target_slug "$name")"; log "removed all runs of $name" ;;
    esac
  fi
  ok "clean done (use 'clean <run> --all' to also delete scan data)"
}

cmd_config() {
  local f
  for f in "$CFG/dastkit.conf" "$CFG"/web/*.conf "$CFG"/email/*.conf "$CFG"/dns/*.conf; do
    [ -f "$f" ] || continue
    echo ""
    printf '%s== %s ==%s\n' "$C_B" "$f" "$C_N"
    sed 's/^/  /' "$f"
  done
  echo ""
}

# ------------------------------------------------------------- doctor -------
cmd_doctor() {
  load_config
  local problems=0

  banner "Host"
  if command -v docker >/dev/null 2>&1; then
    ok "docker: $(docker --version 2>/dev/null | head -n1)"
  else
    err "docker not found - it is the only host requirement"; problems=$((problems + 1))
  fi
  if docker info >/dev/null 2>&1; then
    ok "docker daemon reachable"
  else
    err "docker daemon not reachable - is docker running?"; problems=$((problems + 1))
  fi
  log "bash: ${BASH_VERSION:-unknown} (3.2 is the floor; macOS still ships it)"
  local free
  free="$(df -h "$DK_ROOT" 2>/dev/null | awk 'NR==2{print $4}')"
  log "free space at $DK_ROOT: ${free:-unknown} (about 6 GB of images)"

  banner "Images"
  if [ -f "$CFG/images.lock" ]; then
    ok "pinned - config/images.lock is in effect ($0 unpin to float again)"
  else
    log "floating on the tags in config/dastkit.conf ($0 pin for reproducible scans)"
  fi
  local var img
  for var in IMAGE_ZAP IMAGE_NUCLEI IMAGE_SUBFINDER IMAGE_DNSX \
             IMAGE_NMAP IMAGE_TESTSSL IMAGE_PYTOOLS IMAGE_THEHARVESTER \
             IMAGE_WEBSCAN IMAGE_REPORT; do
    eval "img=\$$var"
    if docker image inspect "$img" >/dev/null 2>&1; then
      ok "$img"
    else
      err "missing: $img"; problems=$((problems + 1))
    fi
  done

  banner "Claude (review tool, triage)"
  if [ "${DK_CLAUDE_REVIEW:-0}" = "1" ]; then
    ok "review tool enabled (DK_CLAUDE_REVIEW=1): reads the scan's raw tool output"
  else
    log "review tool off - set DK_CLAUDE_REVIEW=1 or pass --claude-review to scan (raw output is sent to the model provider)"
  fi
  if [ "${DK_TRIAGE:-0}" = "1" ]; then
    ok "triage enabled (DK_TRIAGE=1): reads report-full.html only, severities ${DK_TRIAGE_SEVERITIES:-critical high}"
  else
    log "triage off - set DK_TRIAGE=1 or pass --triage to scan (report-full.html is sent to the model provider)"
  fi
  if claude_preflight 2>/dev/null; then
    ok "credentials for backend '${DK_CLAUDE_BACKEND:-subscription}' present in the environment"
  else
    warn "backend '${DK_CLAUDE_BACKEND:-subscription}' is not ready:"
    claude_preflight 2>&1 | sed 's/^/    /' >&2 || true
  fi
  if docker image inspect "$IMAGE_TRIAGE" >/dev/null 2>&1; then
    ok "Claude image ($IMAGE_TRIAGE)"
  else
    log "Claude image not built yet - it is built on first use, or: DK_TRIAGE=1 $0 init"
  fi

  banner "Tool registry"
  local f ids="" dupes=0 count=0
  for f in $(tool_files); do
    count=$((count + 1))
    load_tool_meta "$f"
    local why=""
    [ -n "$tool_id" ] || why="$why id"
    [ -n "$tool_scope" ] || why="$why scope"
    [ -n "$tool_gate" ] || why="$why gate"
    [ -n "$tool_image" ] || why="$why image"
    [ "$tool_precision" -gt 0 ] 2>/dev/null || why="$why precision"
    command -v tool_run >/dev/null 2>&1 || why="$why tool_run"
    if [ -n "$why" ]; then
      err "$(basename "$f") is missing:$why"; problems=$((problems + 1))
    fi
    case " $ids " in *" $tool_id "*) err "duplicate tool id: $tool_id"; dupes=1 ;; esac
    ids="$ids $tool_id"
  done
  [ "$dupes" = "1" ] && problems=$((problems + 1))
  ok "$count tools declared in tools/"

  banner "Configuration"
  local wl
  for wl in "$USERENUM_WORDLIST" "$DNSRECON_WORDLIST"; do
    [ "$wl" = "builtin" ] && continue
    case "$wl" in /*) : ;; *) wl="$DK_ROOT/$wl" ;; esac
    if [ -f "$wl" ]; then ok "wordlist: $wl ($(wc -l < "$wl" | tr -d ' ') entries)"
    else err "wordlist not found: $wl"; problems=$((problems + 1)); fi
  done
  ok "reports go to $REPORTS_DIR"

  echo ""
  if [ "$problems" -eq 0 ]; then
    ok "no problems found - ready to scan"
    return 0
  fi
  err "$problems problem(s) found"
  return 1
}

# ------------------------------------------------------------- pinning ------
# Pinning freezes which *image* runs, so a re-scan months later uses the same
# scanner build. It does not freeze what the scanners know: Nuclei's templates
# and Nikto's database refresh inside those images, so a pinned scan is not a
# stale one for signatures — but it is as old as the pin for engine behaviour.
#
# The five locally-built images cannot be pinned this way and do not need to be:
# they carry no registry digest, and each templates/*/Dockerfile already pins
# its tool to an upstream release tag, with a checksum where the tool ships a
# tarball. Rebuilding one reproduces it; `doctor` says which state you are in.
cmd_pin() {
  require_docker
  load_config
  local var img digest wrote=0 skipped=""
  : > "$CFG/images.lock.tmp"
  {
    echo "# Generated by '$0 pin' on $(date '+%Y-%m-%d %H:%M:%S'). Do not edit."
    echo "# Loaded on top of config/dastkit.conf. Remove it with '$0 unpin'."
  } >> "$CFG/images.lock.tmp"
  for var in IMAGE_ZAP IMAGE_NUCLEI IMAGE_SUBFINDER IMAGE_DNSX; do
    eval "img=\$$var"
    digest="$(docker image inspect --format '{{index .RepoDigests 0}}' "$img" 2>/dev/null)"
    if [ -n "$digest" ]; then
      printf '%s="%s"\n' "$var" "$digest" >> "$CFG/images.lock.tmp"
      ok "pinned $var -> $digest"
      wrote=$((wrote + 1))
    else
      skipped="$skipped $img"
    fi
  done
  if [ "$wrote" -eq 0 ]; then
    rm -f "$CFG/images.lock.tmp"
    die "nothing could be pinned - pull the images first: $0 init"
  fi
  mv "$CFG/images.lock.tmp" "$CFG/images.lock"
  [ -n "$skipped" ] && log "not pinnable (no registry digest):$skipped"
  log "the locally-built images are pinned by their Dockerfiles instead"
  ok "wrote $CFG/images.lock"
}

cmd_unpin() {
  if [ -f "$CFG/images.lock" ]; then
    rm -f "$CFG/images.lock"
    ok "removed $CFG/images.lock - images float on the tags again"
  else
    log "not pinned; nothing to do"
  fi
}

# ------------------------------------------------------------- selftest -----
# The one check nothing else substitutes for.
#
# A tool that crashes is easy to notice. A tool that exits 0, writes valid JSON
# and contributes nothing is not — and that is the failure mode that quietly
# erodes coverage as upstream images move. So the selftest scans a deliberately
# weak target and fails if any web tool comes back empty.
#
# The target runs as a container on a private docker network that exists only
# for the duration of the run, and the scanners are attached to that same
# network. Nothing leaves the host and no third party is touched, which is what
# makes this safe to run on a laptop, unlike the scan the rest of the kit does.
#
# It covers the web scope only. The email and DNS scopes need a real mail server
# and a real zone, and standing those up here would prove that the fixture
# works rather than that the tools do. Their coverage rests on the unit tests
# and on reading the raw output of a real engagement.
DK_SELFTEST_NET="dk-selftest-net"
DK_SELFTEST_HOST="dk-selftest-target"
DK_SELFTEST_IMAGE="dastkit/vulnweb:local"

selftest_teardown() {
  docker rm -f "$DK_SELFTEST_HOST" >/dev/null 2>&1 || true
  docker network rm "$DK_SELFTEST_NET" >/dev/null 2>&1 || true
}

cmd_selftest() {
  require_docker
  load_config
  local keep=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --keep) keep=1 ;;
      *) die "unknown option: $1 (selftest takes --keep)" ;;
    esac
    shift
  done

  banner "Building the deliberately weak target"
  docker build -q -t "$DK_SELFTEST_IMAGE" "$DK_ROOT/examples/vuln-web" >/dev/null \
    || die "could not build $DK_SELFTEST_IMAGE"
  ok "built $DK_SELFTEST_IMAGE"

  selftest_teardown
  trap 'selftest_teardown; exit 130' INT TERM
  docker network create "$DK_SELFTEST_NET" >/dev/null 2>&1 \
    || die "could not create the docker network $DK_SELFTEST_NET"
  docker run -d --name "$DK_SELFTEST_HOST" --network "$DK_SELFTEST_NET" \
    --network-alias "$DK_SELFTEST_HOST" "$DK_SELFTEST_IMAGE" >/dev/null \
    || { selftest_teardown; die "could not start the target container"; }

  # Wait for nginx rather than guessing: a scan that starts one second early
  # reports a dead host and the assertions below would blame the tools.
  local i=0 state=""
  while [ "$i" -lt 30 ]; do
    state="$(docker inspect -f '{{.State.Health.Status}}' "$DK_SELFTEST_HOST" 2>/dev/null)"
    [ "$state" = "healthy" ] && break
    i=$((i + 1)); sleep 1
  done
  [ "$state" = "healthy" ] || { selftest_teardown; die "the target never became healthy"; }

  # Scan the address, not the network alias. Nuclei resolves with its own
  # resolvers rather than the container's, so it cannot see Docker's embedded
  # DNS and skipped every request against the alias as "no address found for
  # host" — finding nothing, while every other tool worked. An address needs no
  # resolver at all, and it exercises the IP-target path as a bonus.
  local target
  target="$(docker inspect -f \
    "{{(index .NetworkSettings.Networks \"$DK_SELFTEST_NET\").IPAddress}}" \
    "$DK_SELFTEST_HOST" 2>/dev/null)"
  is_ip "$target" || { selftest_teardown; die "could not read the target's address on $DK_SELFTEST_NET"; }
  ok "target up at $target on the private network $DK_SELFTEST_NET"

  banner "Scanning it"
  # Every container joins the target's network, and nothing else changes.
  DK_NETWORK="$DK_SELFTEST_NET" \
    cmd_scan "$target" --scope web --auto
  local scan_rc=$?

  local sdir
  sdir="$(resolve_scan "$(target_slug "$target")")" || sdir=""
  [ -n "$sdir" ] || { selftest_teardown; die "the selftest scan left no results"; }

  banner "Asserting that every web tool contributed"
  # The output goes to a file rather than through a command substitution: a
  # heredoc inside $( ) is not something bash 3.2 parses reliably, and this
  # runs on the bash macOS ships.
  local assert_log="$sdir/selftest-assertions.log" assert_rc=0
  # -i is load-bearing. Without it docker does not attach stdin, `python3 -`
  # reads EOF, runs an empty program and exits 0 - so the selftest passes having
  # asserted nothing at all, which is precisely the failure it exists to catch.
  # The verdict line below is checked afterwards so that if this breaks again it
  # breaks loudly instead of silently.
  docker run --rm -i --network none \
    --security-opt no-new-privileges --cap-drop ALL \
    --entrypoint python3 \
    -v "$sdir":/out "$IMAGE_REPORT" - > "$assert_log" 2>&1 <<'PY'
import json

EXPECTED = ["zap", "nuclei", "nikto", "whatweb", "wafw00f", "nmap"]

with open("/out/findings/findings.json") as fh:
    doc = json.load(fh)

by_tool = doc["summary"]["by_tool"]
status = {t["tool"]: t["status"] for t in doc["summary"]["tool_status"]}
missing = []

for tool in EXPECTED:
    count = by_tool.get(tool, 0)
    state = status.get(tool, "?")
    print("  %s %-10s %3d findings   (tasks: %s)"
          % ("ok  " if count else "FAIL", tool, count, state))
    if not count:
        missing.append(tool)

# The point of running five web tools is that they overlap. If none of them ever
# agrees with another, correlation is broken even when every tool works.
agreed = [a for a in doc["summary"]["agreement"] if a["corroborated"]]
print("  %s correlation  %d location(s) corroborated by 2+ tools"
      % ("ok  " if agreed else "FAIL", len(agreed)))
if not agreed:
    missing.append("correlation")

if missing:
    print("  contributed nothing: %s" % ", ".join(missing))
    print("SELFTEST-VERDICT: fail")
else:
    print("  every web tool contributed, and they corroborate each other")
    print("SELFTEST-VERDICT: pass")
PY

  grep -v '^SELFTEST-VERDICT:' "$assert_log" || true
  if grep -q '^SELFTEST-VERDICT: pass$' "$assert_log"; then
    assert_rc=0
  elif grep -q '^SELFTEST-VERDICT: fail$' "$assert_log"; then
    assert_rc=1
  else
    err "the assertions never ran - no verdict was printed (see $assert_log)"
    assert_rc=1
  fi

  if [ "$keep" = "1" ]; then
    warn "leaving the target and network up (--keep); remove them with:"
    warn "  docker rm -f $DK_SELFTEST_HOST && docker network rm $DK_SELFTEST_NET"
  else
    selftest_teardown
  fi
  trap - INT TERM

  echo ""
  if [ "$assert_rc" -eq 0 ]; then
    ok "selftest passed (report: $REPORTS_DIR/$(scan_id "$sdir")/report.html)"
    return 0
  fi
  err "selftest FAILED - see $REPORTS_DIR/$(scan_id "$sdir")/report.html"
  [ "$scan_rc" -ne 0 ] && warn "the scan itself also exited $scan_rc"
  return 1
}

usage() {
  cat <<EOF
dastkit $DK_VERSION - container-driven DAST toolkit (host needs only: bash + docker)

Usage:
  $0 init                     build local images, pull public images, verify tools
  $0 doctor                   check the host, the images and the tool registry
  $0 scan <IP|domain> [opts]  run a DAST scan (interactive scope + recon prompts)
  $0 recon <IP|domain> [opts] domain recon only (passive subdomain/asset discovery)
  $0 pause  [run]         pause a running scan (between tasks; Ctrl+C = immediate)
  $0 resume [run]         continue a paused scan
  $0 status [run]         show scan state (latest scan if id omitted)
  $0 report [run] [opts]  (re)generate the report set from the raw output
                              (--severity list, --no-full-report)
  $0 triage [run]         run the Claude triage on an existing scan: it reads
                              report-full.html only and adds context, a verdict and
                              a fix plan (report-triaged.html)
  $0 review [run]         run Claude as a review tool on an existing scan: it
                              reads the captured tool output and raises findings
  $0 list                     list all scans
  $0 tools                    list every tool in the registry and how it is planned
  $0 selftest [--keep]        scan a bundled weak target and assert every tool contributes
  $0 pin                      pin the pulled images to digests, for reproducible scans
  $0 unpin                    drop the pins and float back to the tags
  $0 clean  [scan-id|--all]   remove dastkit containers; --all also deletes scan data
  $0 config                   show all configuration files
  $0 version                  print the version
  $0 help                     this help

scan options:
  --scope web,email,dns     scope groups (default: interactive prompt)
  --hosts "h1 h2 ..."       extra hosts to include (e.g. from recon)
  --domain example.com      domain for DNS tests (for IP targets / widened scope)
  --api-spec openapi.json   optional OpenAPI spec for a targeted ZAP API scan
  --auto                    non-interactive: default scope=all, no recon, start now
  --fail-on <sev>           exit 2 if a finding at/above this level survives
                            (none|info|low|medium|high|critical)
  --min-confidence <n>      suppress single-source findings scoring below n (0-100)
  --network <name>          attach every tool container to this docker network
  --throttle                WAF-friendly profile: delay between tasks and per-
                            request, lower concurrency (see THROTTLE in config)
  -s, --severity <list>     report only these severities (comma separated, or all);
                            --fail-on still sees every finding
  --no-full-report          skip report-full.html (the interactive report with each
                            finding's captured evidence laid out)
  --claude-review           Claude as a review tool over the captured tool output
  --no-claude-review        skip it even if DK_CLAUDE_REVIEW=1
  --triage                  finish with Claude triage of report-full.html and a fix plan
  --no-triage               skip it even if DK_TRIAGE=1
  --debug                   print every docker command line

Scope groups (each covered by several independent tools, correlated in the report):
  web    http/https/api     ZAP + Nuclei + Nikto + WhatWeb + wafw00f
  email  smtp/imap/pop3     Nmap NSE + testssl.sh + mailenum + swaks + checkdmarc
  dns    records/subdomains dnsrecon + subfinder + theHarvester + Nmap + dnsx + dnstwist

Folder layout (everything lives here):
  bin/        this script - the only executable, same place as sastkit's
  config/     default + per-tool parameters - fine-tune freely
  tools/      one file per tool: its metadata and how it runs; plus wordlists
  templates/  Dockerfiles for the locally-built tool images
  report/     the aggregator - identical to sastkit's, so the two can be merged
  triage/     the optional Claude roles (review, triage): Dockerfile + triage.py
  examples/   the deliberately weak target used by selftest
  tests/      everything that can be checked without docker
  reports/    one folder per target, one per run, as sastkit does:
                reports/<target>/<UTC timestamp>/   recon + scan phases, one report set
                reports/<target>/latest             -> the newest run
              a run holds the HTML report set, findings/, raw/ and the task list/pause flag
  logs/       housekeeping logs

Exit codes: 0 ok - 1 error - 2 the --fail-on gate tripped - 4 a required Claude step
failed - 10 scan left paused.
EOF
}

# ------------------------------------------------------------- dispatch -----
main() {
  local cmd="${1:-help}"
  [ $# -gt 0 ] && shift
  case "$cmd" in
    init)            cmd_init "$@" ;;
    doctor)          cmd_doctor "$@" ;;
    selftest)        cmd_selftest "$@" ;;
    pin)             cmd_pin "$@" ;;
    unpin)           cmd_unpin "$@" ;;
    tools)           cmd_tools "$@" ;;
    version)         echo "dastkit $DK_VERSION" ;;
    scan)            cmd_scan "$@" ;;
    recon)           cmd_recon "$@" ;;
    pause)           cmd_pause "$@" ;;
    resume)          cmd_resume "$@" ;;
    status)          cmd_status "$@" ;;
    report)          cmd_report "$@" ;;
    triage)          cmd_triage "$@" ;;
    review)          cmd_review "$@" ;;
    list)            cmd_list "$@" ;;
    clean)           cmd_clean "$@" ;;
    config)          cmd_config "$@" ;;
    help|-h|--help)  usage ;;
    *)               usage; echo; die "unknown command: $cmd" ;;
  esac
}

# The test suite sources this file to exercise the planner, the validators and
# the container profile without docker and without running a scan. Everything
# above is definitions; this is the only line that does anything.
if [ "${DK_SOURCE_ONLY:-0}" != "1" ]; then
  main "$@"
fi
