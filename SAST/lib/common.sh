#!/usr/bin/env bash
# sastkit — shared helpers. Sourced by bin/sastkit.
# Written for bash 3.2 (the version macOS ships): no associative arrays,
# no `mapfile`, no `${var,,}`.

# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
# shellcheck disable=SC2034  # a complete palette; not every colour is in use
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
  C_RESET=$'\033[0m'; C_DIM=$'\033[2m'; C_BOLD=$'\033[1m'
  C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
  C_BLU=$'\033[34m'; C_MAG=$'\033[35m'; C_CYN=$'\033[36m'
else
  C_RESET=""; C_DIM=""; C_BOLD=""
  C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_MAG=""; C_CYN=""
fi

log()   { printf '%s\n' "$*" >&2; }
info()  { printf '%s==>%s %s\n' "$C_BLU$C_BOLD" "$C_RESET" "$*" >&2; }
step()  { printf '%s  ·%s %s\n' "$C_DIM" "$C_RESET" "$*" >&2; }
ok()    { printf '%s  ✓%s %s\n' "$C_GRN" "$C_RESET" "$*" >&2; }
warn()  { printf '%s  !%s %s\n' "$C_YEL" "$C_RESET" "$*" >&2; }
err()   { printf '%s  ✗%s %s\n' "$C_RED" "$C_RESET" "$*" >&2; }
die()   { err "$*"; exit 1; }
debug() { [ "${SK_DEBUG:-0}" = "1" ] && printf '%s  [debug] %s%s\n' "$C_DIM" "$*" "$C_RESET" >&2; return 0; }

lower() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# `sk_contains "needle" "a b c"` — whitespace-delimited membership test.
sk_contains() {
  local needle="$1" hay=" $2 "
  case "$hay" in *" $needle "*) return 0 ;; *) return 1 ;; esac
}

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
# Precedence, lowest to highest:
#   config/sastkit.conf  <  <repo>/.sastkit.conf  <  environment  <  CLI flags
#
# Only variables that arrived in the *environment* may override a config file.
# They are captured once, at startup, before anything has been sourced — reading
# them back from `set` on each call would also pick up values a previous load
# assigned, which would let the global config silently outrank the repo-local one.
#
# Config files are parsed as KEY=VALUE only — never sourced or eval'd, so a
# malicious repo cannot execute host code by putting a command in .sastkit.conf.
# What it may *set* is restricted separately, below.

# ---------------------------------------------------------------------------
# Keys a scanned repository's own .sastkit.conf is allowed to set.
#
# This is an allowlist, and deliberately so. The repository under test is
# untrusted — that assumption is what the read-only mount, the containment guard
# and the whole container model exist to enforce — and the set of *harmful*
# environment variables is open-ended, so enumerating the dangerous ones can only
# ever be incomplete. Two that a denylist missed:
#
#   PATH=/tmp/evil   the host's own `command -v docker` resolves through it,
#                    which is arbitrary code execution on the host from a file
#                    inside the repository being scanned.
#   IMG_BUSYBOX=…    substitutes a container image — and sk_fix_perms mounts the
#                    results tree read-write into that one.
#
# So the repository gets to decide its own scope and its own gate, and nothing
# else. Everything here is per-project by nature and cannot reach outside the
# scan: what to exclude, which tools to run, and how strict the gate is.
#
# Note what this boundary is and is not. It protects the *host* from the
# repository. It does not stop a repository from narrowing its own scan —
# SK_DISABLE and SK_EXCLUDES exist precisely to let it do that, and a repository
# that wants to hide its own findings can always just delete the file. Operators
# who need a scan the repository cannot influence should pass --all-tools and set
# the gate from the environment or the CLI, both of which outrank this file.
SK_CONFIG_ALLOW_FROM_REPO="SK_EXCLUDES SK_ENABLE SK_DISABLE SK_AUTODETECT SK_FAIL_ON SK_MIN_CONFIDENCE"

# Environment variables that arrived before anything was sourced, captured once
# so a config file cannot be mistaken for one. Removed on exit by bin/sastkit.
sk_capture_env_overrides() {
  SK_ENV_OVERRIDES_FILE=$(mktemp "${TMPDIR:-/tmp}/sastkit-env.XXXXXX")
  env | grep '^SK_[A-Z_]*=' >> "$SK_ENV_OVERRIDES_FILE" 2>/dev/null || true
}

sk_cleanup_env_overrides() {
  [ -n "${SK_ENV_OVERRIDES_FILE:-}" ] && rm -f "$SK_ENV_OVERRIDES_FILE"
  return 0
}

# Safely load a config file as KEY=VALUE pairs. Only lines matching
# VARNAME=VALUE are processed; comments and blanks are skipped. Values are
# treated as literal strings — no shell expansion, no eval.
#
# Pass "untrusted" as the second argument for a file that came from the
# repository under test; every key outside SK_CONFIG_ALLOW_FROM_REPO is refused.
sk_source_config() {
  local file="$1" trust="${2:-trusted}"
  [ -f "$file" ] || return 0
  while IFS= read -r line; do
    # Strip leading/trailing whitespace
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    # Skip blanks and comments
    [ -z "$line" ] && continue
    case "$line" in \#*) continue ;; esac
    # Must be VARNAME=VALUE where VARNAME is a valid bash variable name
    case "$line" in
      [A-Za-z_][A-Za-z0-9_]*=*) ;;
      *) continue ;;
    esac
    local var="${line%%=*}"
    local val="${line#*=}"
    if [ "$trust" = "untrusted" ] && ! sk_contains "$var" "$SK_CONFIG_ALLOW_FROM_REPO"; then
      warn "ignoring $var from $file — a scanned repository may only set:" \
           "$SK_CONFIG_ALLOW_FROM_REPO"
      continue
    fi
    # Strip surrounding quotes if present (single or double)
    case "$val" in
      \"*\") val="${val#\"}"; val="${val%\"}" ;;
      \'*\') val="${val#\'}"; val="${val%\'}" ;;
    esac
    export "$var=$val"
  done < "$file"
}

sk_load_config() {
  local repo="${1:-}"

  sk_source_config "$SK_ROOT/config/sastkit.conf"
  # Canonical image tags, then digest pins on top of them if the checkout has
  # been pinned. An absent lock file means floating tags, which is not an error.
  sk_source_config "$SK_ROOT/config/images.tags"
  sk_source_config "$SK_ROOT/config/images.lock"

  if [ -n "$repo" ] && [ -f "$repo/.sastkit.conf" ]; then
    step "using repo config $repo/.sastkit.conf"
    sk_source_config "$repo/.sastkit.conf" untrusted
  fi

  if [ -n "${SK_ENV_OVERRIDES_FILE:-}" ] && [ -f "$SK_ENV_OVERRIDES_FILE" ]; then
    sk_source_config "$SK_ENV_OVERRIDES_FILE"
  fi

  # Output used to live at <repo>/$SK_RESULTS_DIR. It no longer does, and a
  # stale setting would otherwise be ignored in silence.
  if [ -n "${SK_RESULTS_DIR:-}" ] && [ -z "${SK_WARNED_RESULTS_DIR:-}" ]; then
    SK_WARNED_RESULTS_DIR=1
    warn "SK_RESULTS_DIR is obsolete and ignored — results now go to" \
         "$(sk_reports_root)/<repository-name>; use SK_REPORTS_DIR to relocate the tree"
  fi
}

# ---------------------------------------------------------------------------
# Where output goes
# ---------------------------------------------------------------------------
# Results are centralised outside every repository under test. The repository is
# mounted read-only into each container and is never written to by the host
# either, so a scan cannot leave a trace in the code it is inspecting.

# Absolute path of the reports tree. A relative SK_REPORTS_DIR resolves against
# the sastkit installation, not the current directory — otherwise running
# `sastkit scan .` from inside a repository would drop output into it.
sk_reports_root() {
  local d="${SK_REPORTS_DIR:-reports}"
  case "$d" in
    /*) printf '%s' "${d%/}" ;;
    *)  printf '%s' "$SK_ROOT/${d%/}" ;;
  esac
}

# A repository name reduced to one safe path component.
sk_slug() {
  local s
  s="$(printf '%s' "$1" | tr -c 'A-Za-z0-9._-' '-')"
  case "$s" in
    ""|-*|.*) s="repo-$s" ;;
  esac
  printf '%s' "$s"
}

# <reports-root>/<repository-name> for a given repository path.
sk_results_dir_for() {
  printf '%s/%s' "$(sk_reports_root)" "$(sk_slug "$(basename "$1")")"
}

# Resolve a path that does not exist yet: walk up to the deepest ancestor that
# does exist, resolve that with `pwd -P`, then re-append the missing tail. This
# is what lets the containment guard run *before* mkdir — checking a path only
# after creating it would already have written inside the repository, and a
# symlinked reports root is exactly the case the guard exists for.
sk_resolve_intended() {
  local path="$1" tail=""
  while [ -n "$path" ] && [ "$path" != "/" ] && [ ! -d "$path" ]; do
    tail="$(basename "$path")${tail:+/$tail}"
    path="$(dirname "$path")"
  done
  local base
  base="$(cd "$path" 2>/dev/null && pwd -P)" || base="$path"
  printf '%s' "${base%/}${tail:+/$tail}"
}

# Is $1 at or below $2? Both must already be absolute.
sk_path_within() {
  local inner="${1%/}/" outer="${2%/}/"
  case "$inner" in "$outer"*) return 0 ;; *) return 1 ;; esac
}

# The invariant this toolkit will not let itself violate: no writable path may
# resolve inside the repository under test. Checked at every mount site and
# before any host-side write, rather than trusted to stay true by construction.
sk_assert_outside_repo() {
  local path="$1" what="${2:-output path}"
  [ -n "${SK_REPO:-}" ] || return 0
  if sk_path_within "$path" "$SK_REPO"; then
    die "refusing to write $what inside the repository under test: $path"
  fi
}

# ---------------------------------------------------------------------------
# Docker
# ---------------------------------------------------------------------------
sk_require_docker() {
  command -v docker >/dev/null 2>&1 || die "docker not found on PATH"
  docker info >/dev/null 2>&1 || die "cannot talk to the Docker daemon — is Docker running?"
}

sk_image_present() {
  docker image inspect "$1" >/dev/null 2>&1
}

# The aggregator image bakes report/aggregate.py in at build time, so an image
# that merely *exists* is not necessarily the reporting engine in this checkout:
# edit aggregate.py and every later report is still written by the old copy.
# That failure is silent — the scan succeeds, the numbers are right, and only
# the part of the page the stale engine got wrong is missing. So the image
# carries the digest of the file it was built from, and is rebuilt whenever the
# two diverge. Nothing to rebuild in the common case; docker's layer cache makes
# even the rebuild cheap.
sk_engine_digest() {
  local f="$SK_ROOT/report/aggregate.py"
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | cut -d' ' -f1
  else
    sha256sum "$f" | cut -d' ' -f1
  fi
}

sk_image_engine_digest() {
  docker image inspect --format '{{index .Config.Labels "kit.engine.sha256"}}' \
    "$1" 2>/dev/null
}

# Builds the aggregator image if it is missing or was built from a different
# aggregate.py. Returns non-zero only if the image is unusable afterwards.
sk_ensure_report_image() {
  local img="$1" want built
  want="$(sk_engine_digest)"
  built="$(sk_image_engine_digest "$img")"
  if sk_image_present "$img" && [ -n "$want" ] && [ "$built" = "$want" ]; then
    return 0
  fi
  if sk_image_present "$img"; then
    step "reporting engine changed — rebuilding $img"
  else
    step "building $img"
  fi
  if docker build -q --label "kit.engine.sha256=$want" -t "$img" \
       -f "$SK_ROOT/report/Dockerfile" "$SK_ROOT/report" >/dev/null 2>&1; then
    return 0
  fi
  # A rebuild can fail for reasons that have nothing to do with the report —
  # no network for the base image, say. An out-of-date engine still writes a
  # report, so say so plainly and carry on rather than losing the scan.
  if sk_image_present "$img"; then
    warn "could not rebuild $img — reporting with the previously built engine"
    return 0
  fi
  return 1
}

sk_pull_image() {
  local img="$1"
  if sk_image_present "$img"; then
    debug "image already local: $img"
    return 0
  fi
  step "pulling $img"
  if [ -n "${SK_PLATFORM:-}" ]; then
    docker pull --platform "$SK_PLATFORM" "$img" >/dev/null 2>&1
  else
    docker pull "$img" >/dev/null 2>&1
  fi
}

# Named cache volume, so vulnerability databases survive between runs without
# ever exposing a host directory to a container.
sk_cache_volume() {
  local name="sastkit-cache-$1"
  docker volume inspect "$name" >/dev/null 2>&1 || docker volume create "$name" >/dev/null
  printf '%s' "$name"
}

# ---------------------------------------------------------------------------
# The sandbox
# ---------------------------------------------------------------------------
# Every tool runs through this. The contract, enforced here rather than in each
# tool script, is:
#
#   /src   the repository, READ-ONLY — never written by anything
#   /out   <reports-root>/<repository-name>/raw, read-write, outside the repository
#   /tmp   container-local tmpfs, discarded on exit
#
# Nothing else from the host is visible. No capabilities, no privilege
# escalation, bounded CPU and memory, and network only when a tool declares it
# needs to reach a vulnerability database.
#
# The two mounts are deliberately disjoint: the only writable location any tool
# is given lives outside the tree it is reading.
#
# Usage: sk_docker_run <container-name> <net:0|1> <cache-volume-or-empty> \
#                      <cache-mountpoint-or-empty> <image> [args...]
sk_docker_run() {
  local cname="$1"; shift
  local want_net="$1"; shift
  local cache_vol="$1"; shift
  local cache_at="$1"; shift
  local image="$1"; shift

  sk_assert_outside_repo "$SK_RAW" "the /out mount"

  local -a args
  args=(run --rm --name "$cname")

  [ -n "${SK_PLATFORM:-}" ] && args+=(--platform "$SK_PLATFORM")

  if [ "$want_net" = "1" ] && [ "${SK_OFFLINE:-0}" != "1" ]; then
    args+=(--network bridge)
  else
    args+=(--network none)
  fi

  # shellcheck disable=SC2054  # the commas are inside docker's own flag values
  args+=(
    --security-opt no-new-privileges
    --cap-drop ALL
    --memory "${SK_MEMORY:-4g}"
    --cpus "${SK_CPUS:-2}"
    --pids-limit 512
    --tmpfs /tmp:rw,noexec,nosuid,size=2g
    -e HOME=/tmp
    -e "XDG_CACHE_HOME=/tmp/cache"
    -v "$SK_REPO:/src:ro"
    -v "$SK_RAW:/out:rw"
    -w /src
  )

  # No tmpfs shadowing inside /src is needed any more: because /out lives outside
  # the repository, no tool can see another tool's output as if it were
  # application code. (Grype reads a Syft SBOM as a package source, so when
  # results lived in-repo a parallel run had each reporting the other's output.)
  # A leftover .sastkit/ from an older version is still handled, by SK_EXCLUDES.

  if [ -n "$cache_vol" ] && [ -n "$cache_at" ]; then
    args+=(-v "$cache_vol:$cache_at")
  fi

  # Tools may export SK_ENV_ARGS="KEY=VAL KEY=VAL" before calling.
  local kv
  for kv in ${SK_ENV_ARGS:-}; do
    args+=(-e "$kv")
  done

  args+=("$image" "$@")

  debug "docker ${args[*]}"
  docker "${args[@]}"
}

# Run a command with a wall-clock limit. macOS has no coreutils `timeout`, and
# killing the `docker run` client does not reliably stop the container, so the
# watchdog removes the container by name.
# Usage: sk_timeout <seconds> <container-name> <command...>
sk_timeout() {
  local secs="$1"; shift
  local cname="$1"; shift
  local rc=0 pid wd

  "$@" & pid=$!
  (
    local waited=0
    while [ "$waited" -lt "$secs" ]; do
      kill -0 "$pid" 2>/dev/null || exit 0
      sleep 2
      waited=$((waited + 2))
    done
    docker rm -f "$cname" >/dev/null 2>&1
    kill -TERM "$pid" 2>/dev/null
  ) & wd=$!

  wait "$pid" || rc=$?
  kill -TERM "$wd" 2>/dev/null
  wait "$wd" 2>/dev/null || true
  return "$rc"
}

# Free space in whole GB at a path, or empty if it cannot be determined.
# `df -g` is BSD-only and `df -BG` is GNU-only; `-k` is in POSIX and works on
# both, so the conversion happens here instead.
sk_free_gb() {
  df -k "$1" 2>/dev/null | awk 'NR==2 {printf "%d", $4 / 1048576}'
}

# ---------------------------------------------------------------------------
# Repository handling
# ---------------------------------------------------------------------------
# Every caller invokes this inside a command substitution, so it reports failure
# by returning non-zero rather than by calling die: `exit` from a subshell ends
# only the subshell, and the caller would carry on with an empty path — which is
# how a mistyped repository used to end up aggregating $(sk_reports_root)/repo-.
sk_abspath() {
  local p="$1"
  [ -d "$p" ] || { err "not a directory: $p"; return 1; }
  ( cd "$p" && pwd -P )
}

# Name, size, mtime and mode of every entry under a directory. Comparing this
# either side of a scan is how `sastkit selftest` proves the repository came out
# byte-for-byte as it went in.
#
# BSD stat (macOS) and GNU stat (Linux) share neither flag nor format string, and
# neither reliably reports which it is, so the format is chosen by trying one and
# falling back. Prints nothing if neither works, which callers treat as "could
# not verify" rather than "unchanged".
sk_stat_format() {
  if stat -f '%N %z %m %Lp' . >/dev/null 2>&1; then
    printf 'bsd'
  elif stat -c '%n %s %Y %a' . >/dev/null 2>&1; then
    printf 'gnu'
  fi
}

sk_fingerprint() {
  local flavour; flavour="$(sk_stat_format)"
  ( cd "$1" 2>/dev/null || exit 0
    case "$flavour" in
      bsd) find . -print0 2>/dev/null | xargs -0 stat -f '%N %z %m %Lp' 2>/dev/null | sort ;;
      gnu) find . -print0 2>/dev/null | xargs -0 stat -c '%n %s %Y %a' 2>/dev/null | sort ;;
    esac )
}

# Docker Desktop maps bind-mount ownership to the invoking user, but Colima and
# Rancher Desktop do not always. One busybox pass at the end guarantees the
# results are readable and deletable without sudo.
sk_fix_perms() {
  local target="$1"
  # This is the one host-driven write in the whole run; it must never be aimed
  # at the repository.
  sk_assert_outside_repo "$target" "the permission-fix mount"
  docker run --rm --network none \
    -v "$target:/fix" "${IMG_BUSYBOX:-busybox:stable}" \
    sh -c "chown -R $(id -u):$(id -g) /fix 2>/dev/null; chmod -R u+rwX /fix 2>/dev/null" \
    >/dev/null 2>&1 || true
}
