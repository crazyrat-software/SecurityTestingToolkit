# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""One test per dynamic parser, against checked-in samples of real tool output.

A DAST parser fails in a way that is almost invisible: the tool ran, the file is
there, and the parser silently returns nothing because a key was renamed
upstream. These are the assertions that turn that into a red test.
"""
import pytest

from conftest import by_tool


# ---------------------------------------------------------------------------
# what was parsed at all
# ---------------------------------------------------------------------------

def test_every_tool_in_the_fixture_produced_findings(loaded):
    _scan, _findings, seen = loaded
    for tool in ("zap", "nuclei", "nikto", "whatweb", "wafw00f", "nmap", "tlspqc",
                 "testssl.sh", "mailenum", "swaks", "checkdmarc",
                 "dnsrecon", "subfinder", "theHarvester", "dnsx", "dnstwist",
                 "reverse"):
        assert tool in seen, f"{tool} parsed nothing from its fixture"


def test_the_scan_state_is_read(loaded):
    scan, _findings, _seen = loaded
    assert scan.meta["TARGET"] == "www.example.com"
    assert scan.domain == "example.com"
    assert len(scan.tasks) == 19
    assert scan.tasks[0]["tool"] == "probe"
    assert scan.tasks[0]["reports_as"] == "nmap"


def test_every_finding_carries_the_shared_schema(loaded):
    _scan, findings, _seen = loaded
    required = ("tool", "category", "severity", "title", "host", "url", "file",
                "cwe", "cve", "evidence", "remediation", "cvss_score")
    for f in findings:
        for key in required:
            assert key in f, f"{f['tool']} produced a finding without {key}"
        assert f["severity"] in ("critical", "high", "medium", "low", "info")
        assert f["category"] in ("web", "email", "dns", "tls", "recon", "probe")


# ---------------------------------------------------------------------------
# web
# ---------------------------------------------------------------------------

def test_nuclei_keeps_the_identifiers_and_the_proof(loaded):
    _scan, findings, _seen = loaded
    hit = next(f for f in by_tool(findings, "nuclei") if "41773" in f["title"])
    assert hit["severity"] == "high"
    assert hit["cve"] == ["CVE-2021-41773"]
    assert hit["cwe"] == ["CWE-22"]
    # The vector arrives as a string; the score is computed from it here.
    assert hit["cvss_vector"].startswith("CVSS:3.1/")
    assert hit["cvss_score"] == 9.8
    assert "root:x:0:0" in hit["response"], "the response that proves it is kept"
    assert hit["repro"].startswith("curl "), "and so is the command that repeats it"
    assert hit["remediation"] == "Upgrade to Apache 2.4.51 or later."


def test_nuclei_falls_back_to_the_remediation_table(loaded):
    """Most templates carry no remediation of their own."""
    _scan, findings, _seen = loaded
    hit = next(f for f in by_tool(findings, "nuclei") if "xmlrpc" in f["rule_id"])
    assert "XML-RPC" in hit["remediation"] or "xml-rpc" in hit["remediation"].lower()


def test_zap_risk_codes_become_severities(loaded):
    _scan, findings, _seen = loaded
    got = {f["title"]: f["severity"] for f in by_tool(findings, "zap")}
    assert got["SQL Injection"] == "high"
    assert got["Content Security Policy (CSP) Header Not Set"] == "medium"
    assert got["Cookie Without SameSite Attribute"] == "low"
    assert got["X-Content-Type-Options Header Missing"] == "info"


def test_zap_html_is_stripped_from_its_prose(loaded):
    _scan, findings, _seen = loaded
    hit = next(f for f in by_tool(findings, "zap") if f["title"].startswith("Content Security"))
    assert "<p>" not in hit["description"] and "<p>" not in hit["remediation"]
    assert "added layer of security" in hit["description"]
    assert hit["cwe"] == ["CWE-693"]
    assert hit["url"] == "https://www.example.com/"
    assert hit["request"].startswith("GET / HTTP/1.1")


def test_nikto_messages_are_graded_by_what_they_say(loaded):
    _scan, findings, _seen = loaded
    got = {f["rule_id"]: f["severity"] for f in by_tool(findings, "nikto")}
    assert got["999103"] == "low", "a .git exposure is a disclosure"
    assert got["600130"] == "low", "so is directory indexing"
    assert got["999990"] == "medium", "an XSS mention outranks a disclosure"
    assert got["600200"] == "info", "and an ETag inode leak is neither"


def test_whatweb_contributes_context_not_vulnerabilities(loaded):
    _scan, findings, _seen = loaded
    hit = by_tool(findings, "whatweb")[0]
    assert hit["severity"] == "info"
    assert "6 components" in hit["title"]
    assert any("jQuery: 1.4.2" in e for e in hit["evidence"])
    assert any("nginx: 1.18.0" in e for e in hit["evidence"])


@pytest.mark.parametrize("text, expected", [
    # killed by the timeout: no closing bracket, trailing comma
    ('[{"target":"http://a","plugins":{"X":{}}},\n', 1),
    # a redirect leaves several objects, the last one cut off mid-write
    ('[{"target":"http://a","plugins":{}},\n{"target":"http://b","plugins":{}},\n{"tar', 2),
    # bare concatenated objects
    ('{"target":"http://a","plugins":{}}\n{"target":"http://b","plugins":{}}', 2),
])
def test_whatweb_recovers_from_truncated_json(ag, tmp_path, capsys, text, expected):
    path = tmp_path / "whatweb-h-1.json"
    path.write_text(text)
    scan = ag.DynamicScan.__new__(ag.DynamicScan)
    assert len(scan.parse_whatweb(str(path))) == expected
    assert "could not parse" not in capsys.readouterr().err


@pytest.mark.parametrize("text, needle", [
    ("[", "no answer from the target"),
    ("[\n", "no answer from the target"),
    ("ERROR: Unable to connect", "starts with 'ERROR"),
])
def test_whatweb_empty_or_junk_file_is_explained(ag, tmp_path, capsys, text, needle):
    path = tmp_path / "whatweb-h-1.json"
    path.write_text(text)
    scan = ag.DynamicScan.__new__(ag.DynamicScan)
    assert scan.parse_whatweb(str(path)) == []
    assert needle in capsys.readouterr().err


def test_wafw00f_says_how_to_read_the_other_web_results(loaded):
    _scan, findings, _seen = loaded
    hit = by_tool(findings, "wafw00f")[0]
    assert "Cloudflare" in hit["title"]
    assert "masked" in hit["description"] or "lower bound" in hit["description"]


# ---------------------------------------------------------------------------
# email
# ---------------------------------------------------------------------------

def test_testssl_keeps_its_own_grading_and_drops_the_rest(loaded):
    _scan, findings, _seen = loaded
    hits = by_tool(findings, "testssl.sh")
    got = {f["rule_id"]: f["severity"] for f in hits}
    assert got["ROBOT"] == "critical"
    assert got["SSLv3"] == "high"
    assert got["TLS1_1"] == "low"
    # OK and INFO lines are observations, not findings, and must not be reported.
    assert "cert_expiration_status" not in got
    assert "scanTime" not in got
    assert next(f for f in hits if f["rule_id"] == "ROBOT")["cve"] == ["CVE-2017-13099"]


# ---------------------------------------------------------------------------
# tls
# ---------------------------------------------------------------------------

def _tlspqc(ag, tmp_path, **changes):
    """Parse a probe document built from the 443 fixture with `changes` applied."""
    import json
    from conftest import FIXTURE_SCAN
    doc = json.loads((FIXTURE_SCAN / "raw" / "tlspqc-www.example.com-443.json").read_text())
    doc.update(changes)
    raw = tmp_path / "raw"
    raw.mkdir(exist_ok=True)
    path = raw / "tlspqc-x-443.json"
    path.write_text(json.dumps(doc))
    (raw / "_manifest.json").write_text('{"kit": "dastkit"}')
    scan = ag.DynamicScan(str(tmp_path))
    return {f["rule_id"]: f for f in scan.parse_tlspqc(str(path))}


def test_tlspqc_reports_a_server_that_negotiates_post_quantum(loaded):
    _scan, findings, _seen = loaded
    hits = {f["rule_id"]: f for f in by_tool(findings, "tlspqc") if f["url"].endswith(":443")}
    pq = hits["pqc-kex-supported"]
    assert pq["severity"] == "info", "good news is recorded, not alarmed about"
    assert pq["category"] == "tls"
    assert "X25519MLKEM768" in pq["title"]
    assert "pqc-kex-absent" not in hits and "legacy-protocols" not in hits
    # A classical certificate is expected today and must not be raised as a defect.
    assert hits["cert-classical"]["severity"] == "info"
    assert "TLSv1.3" in " ".join(hits["tls-summary"]["evidence"])


def test_tlspqc_flags_a_server_with_no_post_quantum_and_old_protocols(loaded):
    _scan, findings, _seen = loaded
    hits = {f["rule_id"]: f for f in by_tool(findings, "tlspqc") if f["url"].endswith(":25")}
    assert hits["pqc-kex-absent"]["severity"] == "low"
    assert "harvest now" in hits["pqc-kex-absent"]["description"]
    assert "X25519MLKEM768" in hits["pqc-kex-absent"]["remediation"]
    legacy = hits["legacy-protocols"]
    assert legacy["severity"] == "medium"
    assert "TLSv1.0" in legacy["title"] and "TLSv1.1" in legacy["title"]
    assert legacy["cwe"] == ["CWE-327"]
    assert "STARTTLS smtp" in hits["tls-summary"]["title"]


def test_tlspqc_without_tls13_says_post_quantum_is_impossible(ag, tmp_path):
    protocols = [{"name": n, "supported": n == "TLSv1.2", "cipher": ""}
                 for n in ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")]
    got = _tlspqc(ag, tmp_path, protocols=protocols,
                  groups=[{"name": "X25519MLKEM768", "kind": "hybrid", "accepted": False}])
    assert got["tls13-absent"]["severity"] == "low"
    assert "pqc-kex-absent" not in got, "one finding for one cause"


def test_tlspqc_notices_a_hybrid_group_the_server_does_not_prefer(ag, tmp_path):
    default = {"protocol": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
               "group": "X25519", "temp_key": "", "signature": ""}
    got = _tlspqc(ag, tmp_path, default=default)
    assert got["pqc-kex-not-preferred"]["severity"] == "low"
    assert "pqc-kex-supported" not in got


def test_tlspqc_certificate_checks(ag, tmp_path):
    import json
    from conftest import FIXTURE_SCAN
    base = json.loads((FIXTURE_SCAN / "raw" / "tlspqc-www.example.com-443.json").read_text())["certificate"]
    got = _tlspqc(ag, tmp_path, certificate=dict(base, not_after="Jan  1 00:00:00 2020 GMT"))
    assert got["cert-expired"]["severity"] == "high"
    got = _tlspqc(ag, tmp_path, certificate=dict(base, key_bits=1024))
    assert got["cert-weak-key"]["severity"] == "high"
    got = _tlspqc(ag, tmp_path, certificate=dict(base, signature_algorithm="sha1WithRSAEncryption"))
    assert got["cert-weak-signature"]["severity"] == "medium"
    got = _tlspqc(ag, tmp_path, certificate=dict(base, verification="18 (self-signed certificate)"))
    assert got["cert-untrusted"]["severity"] == "low"
    got = _tlspqc(ag, tmp_path, certificate=dict(base, key_type="ML-DSA-65", key_bits=None,
                                                 signature_algorithm="ML-DSA-65", post_quantum=True))
    assert got["cert-pq"]["severity"] == "info"
    assert "cert-classical" not in got
    assert "cert-expired" not in _tlspqc(ag, tmp_path), "the fixture certificate is valid"


def test_tlspqc_reports_an_endpoint_that_never_answered_tls(ag, tmp_path):
    got = _tlspqc(ag, tmp_path, tls=False, default=None, protocols=[], groups=[],
                  certificate={}, errors=["no TLS handshake: wrong version number"])
    assert list(got) == ["tls-no-handshake"]
    assert got["tls-no-handshake"]["severity"] == "info"
    assert "wrong version number" in got["tls-no-handshake"]["evidence"][0]


def test_tls_findings_link_only_to_trusted_sources(loaded, ag):
    _scan, findings, _seen = loaded
    from urllib.parse import urlparse
    for f in by_tool(findings, "tlspqc"):
        for ref in f["refs"]:
            assert urlparse(ref).hostname in ag.TRUSTED_HOSTS, ref


def test_nmap_nse_output_is_read_for_the_answers_that_matter(loaded):
    _scan, findings, _seen = loaded
    hits = by_tool(findings, "nmap")
    relay = next(f for f in hits if "open relay" in f["title"].lower())
    assert relay["severity"] == "high"
    users = next(f for f in hits if "enumeration" in f["title"].lower())
    assert users["severity"] == "medium"
    assert users["cwe"] == ["CWE-203"]
    axfr = next(f for f in hits if "zone transfer" in f["title"].lower())
    assert axfr["severity"] == "high"
    # STARTTLS being supported is not a finding; it is recorded, at info.
    starttls = next(f for f in hits if "smtp-starttls" in f["rule_id"])
    assert starttls["severity"] == "info"


def test_only_open_ports_are_reported(loaded):
    _scan, findings, _seen = loaded
    ports = {f["url"] for f in by_tool(findings, "nmap") if f["rule_id"] == "open-port"}
    assert "203.0.113.10:80" in ports
    assert "203.0.113.10:25" in ports
    assert not any(p.endswith(":3000") for p in ports), "a closed port is not an open one"


def test_mailenum_reports_valid_and_ambiguous_but_not_invalid(loaded):
    _scan, findings, _seen = loaded
    hits = by_tool(findings, "mailenum")
    assert any(f["severity"] == "medium" and "root" in f["title"] for f in hits)
    assert any(f["severity"] == "low" and "admin" in f["title"] for f in hits)
    assert not any("nosuchuser" in f["title"] for f in hits)
    assert any("unreachable" in f["title"] for f in hits), "an unreachable port is recorded"


def test_swaks_reads_the_transcript_for_auth_without_tls(loaded):
    _scan, findings, _seen = loaded
    hits = by_tool(findings, "swaks")
    auth = next(f for f in hits if f["rule_id"] == "auth-without-tls")
    assert auth["severity"] == "medium"
    assert auth["cwe"] == ["CWE-319"]
    assert "PLAIN LOGIN" in auth["description"]
    starttls = next(f for f in hits if f["rule_id"] == "starttls-absent")
    assert starttls["severity"] == "low"
    assert any(f["rule_id"] == "transcript" for f in hits), "the evidence is kept either way"


def test_checkdmarc_reads_published_policy(loaded):
    _scan, findings, _seen = loaded
    got = {f["rule_id"]: f for f in by_tool(findings, "checkdmarc")}
    assert got["dnssec"]["severity"] == "low"
    assert got["dmarc-none"]["severity"] == "low"
    assert got["spf-softfail"]["severity"] == "low"
    assert got["mta-sts"]["severity"] == "low"
    assert got["tls-rpt"]["severity"] == "info"
    assert "spf-missing" not in got, "a valid SPF record is not a missing one"
    assert got["spf-warning"]["description"].startswith("SPF record has more than")


# ---------------------------------------------------------------------------
# dns
# ---------------------------------------------------------------------------

def test_a_successful_zone_transfer_is_high(loaded):
    _scan, findings, _seen = loaded
    axfr = next(f for f in by_tool(findings, "dnsrecon") if f["rule_id"] == "axfr")
    assert axfr["severity"] == "high"
    assert axfr["cwe"] == ["CWE-200"]
    assert "internal-vpn.example.com" in axfr["evidence"][0], "the zone is the evidence"


def test_the_standard_record_dump_is_information(loaded):
    _scan, findings, _seen = loaded
    std = next(f for f in by_tool(findings, "dnsrecon") if f["rule_id"] == "std")
    assert std["severity"] == "info"


def test_subfinder_jsonl_is_read(loaded):
    """`subfinder -json` writes one object per line, not an array."""
    _scan, findings, _seen = loaded
    hit = by_tool(findings, "subfinder")[0]
    assert "4 hosts" in hit["title"]
    assert "staging.example.com" in hit["evidence"]


def test_theharvester_hosts_are_read(loaded):
    _scan, findings, _seen = loaded
    hit = by_tool(findings, "theHarvester")[0]
    assert "old-intranet.example.com" in hit["evidence"]


def test_dnsx_records_are_collected(loaded):
    _scan, findings, _seen = loaded
    hit = by_tool(findings, "dnsx")[0]
    assert any(e.startswith("MX:") for e in hit["evidence"])
    assert any(e.startswith("NS:") for e in hit["evidence"])


def test_dnstwist_reports_only_registered_lookalikes(loaded):
    _scan, findings, _seen = loaded
    hit = by_tool(findings, "dnstwist")[0]
    assert hit["severity"] == "low"
    assert "2" in hit["title"], "the original and the unregistered one do not count"
    joined = " ".join(hit["evidence"])
    assert "examp1e.com" in joined and "examples.com" in joined
    assert "exmple.com" not in joined, "an unregistered permutation is not a finding"
    assert "example.com  A=" not in joined, "and neither is the domain itself"


# ---------------------------------------------------------------------------
# robustness
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    "nuclei-x.jsonl", "zap-x.json", "nikto-x.json", "whatweb-x.json",
    "wafw00f-x.json", "testssl-x.json", "tlspqc-x-443.json", "mailenum-x.json", "swaks-x-25.txt",
    "checkdmarc-x.json", "nmap-probe-x.xml", "subfinder-x.json",
    "theharvester-x.json", "dnsrecon-std-x.txt", "dnsx-x.jsonl",
    "reverse-x.txt",
])
def test_a_truncated_or_empty_file_is_not_a_crash(ag, tmp_path, name):
    """A tool killed by its timeout leaves a half-written file behind, and the
    report still has to be produced from whatever else finished."""
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "_manifest.json").write_text('{"kit": "dastkit"}')
    (raw / name).write_text('{"broken": ')
    _scan, findings, _seen = ag.load_all_dynamic(str(tmp_path))
    assert isinstance(findings, list)

    (raw / name).write_text("")
    _scan, findings, _seen = ag.load_all_dynamic(str(tmp_path))
    assert findings == [], "an empty file is a tool that produced nothing"


def test_an_empty_dnstwist_file_is_a_result_not_a_failure(ag, tmp_path):
    """dnstwist with -r writes zero bytes when no look-alike is registered.

    It is the one tool here whose empty output is an answer, so it is excluded
    from the rule above: reporting nothing would lose a finding the operator
    asked for.
    """
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "_manifest.json").write_text('{"kit": "dastkit"}')
    (raw / "dnstwist-example.com.json").write_text("")
    _scan, findings, _seen = ag.load_all_dynamic(str(tmp_path))
    assert len(findings) == 1
    assert findings[0]["severity"] == "info"
    assert "No registered look-alike" in findings[0]["title"]
