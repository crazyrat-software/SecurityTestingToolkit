#!/usr/bin/env bash
# Target, scope and scan-id handling.
#
# These are the functions that decide what dastkit is about to send traffic to.
# A validator that accepts something it should not is how a scan ends up
# pointed at the wrong host, so each one is checked against the shapes that
# actually turn up: bare addresses, single-label docker hostnames, trailing
# dots, and the strings someone pastes in by accident.
set -u
DIR="$(cd "$(dirname "$0")" && pwd -P)"
. "$DIR/harness.sh"
DK_SOURCE_ONLY=1 . "$DIR/../../bin/dastkit.sh"
load_config

suite "is_ip"
assert_ok    "a dotted quad is an address"        -- is_ip 203.0.113.10
assert_ok    "so is 0.0.0.0"                      -- is_ip 0.0.0.0
assert_ok    "and 255.255.255.255"                -- is_ip 255.255.255.255
assert_fails "256 is out of range"                -- is_ip 256.0.0.1
assert_fails "three octets is not an address"     -- is_ip 203.0.113
assert_fails "five octets is not either"          -- is_ip 203.0.113.10.1
assert_fails "a hostname is not an address"       -- is_ip example.com
assert_fails "and neither is the empty string"    -- is_ip ""

suite "validate_target"
assert_ok    "a domain is a target"               -- validate_target example.com
assert_ok    "a subdomain is a target"            -- validate_target mail.example.co.uk
assert_ok    "an address is a target"             -- validate_target 203.0.113.10
assert_ok    "a single-label docker host is one"  -- validate_target dk-selftest-target
assert_fails "a URL is not a target"              -- validate_target "https://example.com/"
assert_fails "nor is a host:port"                 -- validate_target "example.com:443"
assert_fails "nor a space-separated pair"         -- validate_target "a.com b.com"
assert_fails "nor a leading hyphen"               -- validate_target "-example.com"
assert_fails "nor a shell metacharacter"          -- validate_target 'example.com;id'
assert_fails "nor the empty string"               -- validate_target ""

suite "validate_scope"
validate_scope "web" && assert_eq "web" "$SCOPE_NORM" "one group normalises to itself"
validate_scope "WEB, dns" && assert_eq "web,dns" "$SCOPE_NORM" "case and spaces are cleaned"
validate_scope "web,web,email" && assert_eq "web,email" "$SCOPE_NORM" "duplicates collapse"
assert_fails "an unknown group is refused"        -- validate_scope "web,ftp"
assert_fails "and so is an empty scope"           -- validate_scope ""

suite "scope_selected"
assert_ok    "web runs when web is in scope"      -- scope_selected web "web,dns"
assert_fails "and not when it is not"             -- scope_selected web "dns"
assert_ok    "the probe runs for web"             -- scope_selected probe "web"
assert_ok    "the probe runs for email"           -- scope_selected probe "email"
assert_fails "but not for dns alone"              -- scope_selected probe "dns"
# "webmail" must not match "web": the check is on whole groups, not substrings.
assert_fails "a longer group name is not a match" -- scope_selected web "webmail"

suite "new_scan_id"
id="$(new_scan_id "WWW.Example.COM" scan)"
case "$id" in
  scan-www-example-com-*) _t_pass "the target is lowercased and sanitised" ;;
  *) _t_fail "the target is lowercased and sanitised" "got: $id" ;;
esac
id="$(new_scan_id "../../etc/passwd" scan)"
assert_not_contains "$id" "/" "a path in the target cannot escape the scan directory"
assert_not_contains "$id" ".." "and neither can a parent reference"
id="$(new_scan_id "$(printf 'a%.0s' $(seq 1 80))" scan)"
assert_eq "32" "$(printf '%s' "$id" | cut -d- -f2 | wc -c | tr -d ' ' | awk '{print $1-1}')" \
  "a very long target is truncated to 32 characters"

finish
