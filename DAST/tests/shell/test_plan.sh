#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
# The planner and the task state machine.
#
# The plan is the operator's last chance to see what is about to be sent, and
# on a paused scan the task file is the only record of what has already run. A
# planner that quietly drops a tool, or a state machine that loses a task on
# resume, is invisible until someone reads the report and wonders why a whole
# scope is missing.
set -u
DIR="$(cd "$(dirname "$0")" && pwd -P)"
. "$DIR/harness.sh"
ROOT="$(cd "$DIR/../.." && pwd -P)"
DK_SOURCE_ONLY=1 . "$ROOT/bin/dastkit"
load_config

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

plan() { # scope hosts domain [target] -> the plan on stdout, one task per line
  local scope="$1" hosts="$2" domain="$3" target="${4:-example.com}"
  local d="$TMP/plan-$$-$RANDOM"
  init_scan_dir "$d" "$target" "$domain" "$hosts" "$scope"
  build_plan "$d" "$target" "$domain" "$hosts" "$scope"
  cat "$d/tasks.tsv"
  rm -rf "$d"
}

tools_in() { awk -F'\t' '{print $4}' | sort -u | tr '\n' ' '; }

suite "a web scan plans the probe and every web tool, once per host"
out="$(plan web "a.example.com b.example.com" example.com)"
assert_eq "nikto nuclei probe wafw00f whatweb zap " "$(printf '%s\n' "$out" | tools_in)" \
  "the five web tools and the probe are planned"
assert_eq "2" "$(printf '%s\n' "$out" | awk -F'\t' '$4=="zap"' | wc -l | tr -d ' ')" \
  "ZAP is planned once per host"
assert_eq "12" "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" \
  "six tools times two hosts is twelve tasks"

suite "the zap API scan is planned only when a spec was given"
assert_not_contains "$(plan web a.example.com example.com)" "zap-api" \
  "no --api-spec, no API task"
API_SPEC="openapi.json"
assert_contains "$(plan web a.example.com example.com)" "zap-api" \
  "with --api-spec it is planned"
API_SPEC=""

suite "an email scan plans the per-host tools and the per-domain one"
out="$(plan email a.example.com example.com)"
assert_eq "checkdmarc mailenum nmap-mail probe swaks testssl " \
  "$(printf '%s\n' "$out" | tools_in)" "every email tool is planned"
assert_eq "1" "$(printf '%s\n' "$out" | awk -F'\t' '$4=="checkdmarc"' | wc -l | tr -d ' ')" \
  "checkdmarc is planned once for the domain, not once per host"

suite "a dns scan needs a domain, and falls back to a reverse lookup without one"
out="$(plan dns 203.0.113.10 "" 203.0.113.10)"
assert_eq "reverse " "$(printf '%s\n' "$out" | tools_in)" \
  "an address with no domain gets the reverse lookup and nothing else"
out="$(plan dns a.example.com example.com)"
assert_not_contains "$out" "	reverse	" "with a domain the reverse lookup is not planned"
assert_contains "$out" "dnsrecon" "and the DNS tools are"

suite "dnsrecon fans out over one task per record type"
out="$(plan dns a.example.com example.com)"
count="$(printf '%s\n' "$out" | awk -F'\t' '$4=="dnsrecon"' | wc -l | tr -d ' ')"
expected="$(printf '%s\n' $DNSRECON_TYPES | wc -l | tr -d ' ')"
assert_eq "$expected" "$count" "one dnsrecon task per type in DNSRECON_TYPES"
assert_contains "$out" "	dnsrecon	example.com	30-dnsrecon.sh	axfr	" \
  "the record type is carried in the task's args column"

suite "a tls scan plans the probe and the post-quantum probe, once per host"
out="$(plan tls "a.example.com b.example.com" example.com)"
assert_eq "probe tlspqc " "$(printf '%s\n' "$out" | tools_in)" \
  "the probe and tlspqc, and no web, email or dns tool"
assert_eq "2" "$(printf '%s\n' "$out" | awk -F'\t' '$4=="tlspqc"' | wc -l | tr -d ' ')" \
  "tlspqc is planned once per host"
assert_contains "$out" "	tls	tlspqc	" "and is filed under the tls scope"
assert_not_contains "$(plan web a.example.com example.com)" "tlspqc" \
  "a web-only scan does not plan it"

suite "the probe is planned for web and email, and never for dns alone"
assert_contains "$(plan web a.example.com example.com)" "	probe	" "web plans the probe"
assert_contains "$(plan email a.example.com example.com)" "	probe	" "email plans the probe"
assert_contains "$(plan tls a.example.com example.com)" "	probe	" "tls plans the probe"
assert_not_contains "$(plan dns a.example.com example.com)" "	probe	" \
  "dns alone does not, because it needs no port map"

suite "a combined scope plans every group, not just the first"
out="$(plan web,email,dns a.example.com example.com)"
for tool in zap nuclei nikto whatweb wafw00f nmap-mail testssl mailenum swaks \
            checkdmarc dnsrecon subfinder theharvester nmap-dns dnsx dnstwist probe; do
  assert_contains "$out" "	$tool	" "web,email,dns plans $tool"
done
out="$(plan web,email,dns,tls a.example.com example.com)"
for tool in zap testssl dnsrecon tlspqc probe; do
  assert_contains "$out" "	$tool	" "web,email,dns,tls plans $tool"
done

suite "recon plans only the passive tools"
d="$TMP/recon"
init_scan_dir "$d" example.com example.com example.com recon
build_recon_plan "$d" example.com
assert_eq "dnsrecon subfinder theharvester " "$(tools_in < "$d/tasks.tsv")" \
  "subfinder, theHarvester and dnsrecon, and nothing that touches the target"
assert_eq "1" "$(awk -F'\t' '$4=="dnsrecon"' "$d/tasks.tsv" | wc -l | tr -d ' ')" \
  "recon takes the standard records only, never a brute force"
assert_contains "$(cat "$d/tasks.tsv")" "	std	" "and says so in the args column"

suite "task rows carry everything the runner and the report need"
row="$(awk -F'\t' 'NR==1' "$d/tasks.tsv")"
assert_eq "9" "$(printf '%s' "$row" | awk -F'\t' '{print NF}')" "nine columns"
assert_eq "pending" "$(printf '%s' "$row" | cut -f2)" "a new task starts pending"
assert_contains "$(printf '%s' "$row" | cut -f6)" ".sh" "column 6 names the tool file"
assert_contains "$(printf '%s' "$row" | cut -f8)" "raw/" "column 8 is the log path"
assert_ne "" "$(printf '%s' "$row" | cut -f9)" "column 9 says which tool it reports as"

suite "the state machine"
assert_eq "3" "$(count_tasks "$d" pending)" "three tasks are pending"
set_task "$d" t001 done
assert_eq "1" "$(count_tasks "$d" done)" "marking one done moves it"
assert_eq "2" "$(count_tasks "$d" pending)" "and takes it out of pending"
set_task "$d" t002 failed
assert_eq "1" "$(count_tasks "$d" failed)" "a failed task is recorded as failed"
assert_eq "3" "$(wc -l < "$d/tasks.tsv" | tr -d ' ')" "and no task is ever lost"

suite "web_targets_for turns open ports into URLs"
mkdir -p "$TMP/probe/raw"
cat > "$TMP/probe/raw/nmap-probe-h.example.com.xml" <<'XML'
<nmaprun><host><address addr="203.0.113.10"/><ports>
<port protocol="tcp" portid="80"><state state="open"/></port>
<port protocol="tcp" portid="443"><state state="open"/></port>
<port protocol="tcp" portid="8443"><state state="open"/></port>
<port protocol="tcp" portid="25"><state state="open"/></port>
</ports></host></nmaprun>
XML
urls="$(web_targets_for "$TMP/probe" h.example.com | tr '\n' ' ')"
assert_contains "$urls" "https://h.example.com/" "443 becomes https"
assert_contains "$urls" "http://h.example.com/" "80 becomes http"
assert_contains "$urls" "https://h.example.com:8443/" "8443 keeps its port and stays https"
assert_not_contains "$urls" ":25" "a mail port is not offered to the web tools"
mails="$(mail_targets_for "$TMP/probe" h.example.com | tr '\n' ' ')"
assert_contains "$mails" "smtp://h.example.com:25" "25 becomes an smtp target"
assert_not_contains "$mails" ":443" "and a web port is not offered to the mail tools"

suite "tls_targets_for names every open TLS port and how it starts TLS"
tls="$(TLSPQC_EXTRA_PORTS="" tls_targets_for "$TMP/probe" h.example.com | tr '\n' ',')"
assert_eq "25 smtp,443 -,8443 -," "$tls" \
  "443 and 8443 are implicit TLS, 25 is STARTTLS, and plain 80 is not offered"
tls="$(TLSPQC_EXTRA_PORTS="587:smtp 4433 443 abc" tls_targets_for "$TMP/probe" h.example.com | tr '\n' ',')"
assert_contains "$tls" "587 smtp" "an extra port can name its STARTTLS protocol"
assert_contains "$tls" "4433 -" "or default to implicit TLS"
assert_eq "1" "$(printf '%s' "$tls" | tr ',' '\n' | grep -c '^443 ')" \
  "a port that is both open and listed is audited once"
assert_not_contains "$tls" "abc" "and a non-numeric entry is ignored"
assert_eq "443 -" "$(TLSPQC_EXTRA_PORTS="" tls_targets_for "$TMP/empty" unprobed.example.com)" \
  "with no probe output the fallback is 443, not nothing"

suite "a host with no probe output still gets a web target"
mkdir -p "$TMP/empty/raw"
assert_eq "https://unprobed.example.com/" \
  "$(web_targets_for "$TMP/empty" unprobed.example.com)" \
  "the fallback is https on the default port, not nothing at all"

finish
