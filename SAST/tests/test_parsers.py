# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""Reading each tool's native output.

A parser that quietly returns nothing looks exactly like a clean repository —
which is the failure mode this whole toolkit is built to refuse. So these assert
what each parser must extract, not merely that it did not crash.
"""
import json

import pytest


@pytest.fixture(scope="module")
def by_tool(loaded):
    findings, _runs, _seen = loaded
    out = {}
    for f in findings:
        out.setdefault(f["tool"], []).append(f)
    return out


def test_every_fixture_tool_contributes(loaded):
    """The same assertion `sastkit selftest` makes, at unit-test speed."""
    _findings, _runs, seen = loaded
    assert set(seen) == {"semgrep", "gosec", "bandit", "bearer", "hadolint",
                         "gitleaks", "trivy", "grype", "osv", "trufflehog",
                         "shellcheck", "pmd", "psalm"}


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------

def test_semgrep_finding_is_read_whole(by_tool):
    f = next(f for f in by_tool["semgrep"] if f["start_line"] == 42)
    assert f["file"] == "src/app.py"
    assert f["severity"] == "high", "security-severity 8.5 is a high, not the SARIF level"
    assert f["cwe"] == ["CWE-94"]
    assert f["title"] == "Detected subprocess function with user-controlled input."
    assert "subprocess.call" in f["snippet"]
    assert f["help_uri"].startswith("https://semgrep.dev/")


def test_security_severity_outranks_the_sarif_level(by_tool):
    """SARIF levels are three-valued; the CVSS-style property is the real one."""
    xss = next(f for f in by_tool["semgrep"] if f["start_line"] == 88)
    assert xss["severity"] == "medium", "6.1 is medium even though level is warning"


def test_gosec_cwe_comes_from_the_taxonomy_relationship(by_tool):
    f = by_tool["gosec"][0]
    assert f["cwe"] == ["CWE-78"]
    assert f["severity"] == "high"


def test_bandit_gets_a_cwe_it_never_emitted(by_tool):
    """B602 carries no CWE anywhere in the SARIF. The table supplies one."""
    f = by_tool["bandit"][0]
    assert f["rule_id"] == "B602"
    assert f["cwe"] == ["CWE-78"]


def test_bearer_cwe_is_inferred_and_flagged_as_such(by_tool):
    f = by_tool["bearer"][0]
    assert f["cwe"] == ["CWE-327"]
    assert f["extra"]["cwe_inferred"] is True, "an inferred CWE must be marked"


def test_an_extracted_cwe_is_not_flagged_as_inferred(by_tool):
    assert by_tool["semgrep"][0]["extra"]["cwe_inferred"] is False


def test_hadolint_is_read_as_a_low_severity_iac_finding(by_tool):
    f = by_tool["hadolint"][0]
    assert f["category"] == "iac"
    assert f["severity"] == "low"
    assert f["file"] == "Dockerfile"


def test_shellcheck_json_is_read_and_unquoted_expansion_gets_a_cwe(by_tool):
    """ShellCheck has no SARIF, so its json1 is parsed natively. SC2046 is the
    unquoted-substitution case, which the table files as argument injection."""
    by_rule = {f["rule_id"]: f for f in by_tool["shellcheck"]}
    f = by_rule["SC2046"]
    assert f["category"] == "sast"
    assert f["file"] == "scripts/deploy.sh" and f["start_line"] == 7
    assert f["cwe"] == ["CWE-88"]
    assert f["severity"] == "medium", "a warning on a CWE-mapped code is the injection kind"
    assert f["help_uri"] == "https://www.shellcheck.net/wiki/SC2046"


def test_shellcheck_codes_that_are_not_weaknesses_stay_without_a_cwe(by_tool):
    """SC2115 and a parse error are not in the table, so they carry no CWE rather
    than an invented one; the parse error is the only one that reaches medium."""
    by_rule = {f["rule_id"]: f for f in by_tool["shellcheck"]}
    assert by_rule["SC2115"]["cwe"] == []
    assert by_rule["SC2115"]["severity"] == "low", "a warning with no CWE stays low"
    assert by_rule["SC1072"]["cwe"] == []
    assert by_rule["SC1072"]["severity"] == "medium"
    assert {f["severity"] for f in by_tool["shellcheck"]} <= {"low", "medium"}


def test_shellcheck_accepts_the_older_bare_list_format(ag):
    got = ag.parse_shellcheck([{"file": "/src/a.sh", "line": 3, "level": "info",
                               "code": 2086, "message": "Double quote."}])
    assert got[0]["severity"] == "info" and got[0]["file"] == "a.sh"
    assert got[0]["end_line"] == 3 and got[0]["cwe"] == ["CWE-88"]


def test_an_empty_shellcheck_result_still_counts_as_a_tool_that_ran(tmp_path, ag):
    (tmp_path / "shellcheck.json").write_text('{"comments":[]}')
    findings, _runs, seen = ag.load_all(str(tmp_path))
    assert findings == [] and seen == ["shellcheck"]


def test_pmd_gets_a_cwe_it_never_emitted(by_tool):
    """PMD names the rule and links its docs but carries no CWE; the table supplies
    one for the rules that are weaknesses, which is what lets it corroborate."""
    f = next(f for f in by_tool["pmd"] if f["rule_id"] == "HardCodedCryptoKey")
    assert f["cwe"] == ["CWE-321"]
    assert f["category"] == "sast"
    assert f["file"] == "src/main/java/Vuln.java" and f["start_line"] == 9
    assert f["severity"] == "medium"


def test_psalm_findings_are_named_by_issue_not_by_number(by_tool):
    """Psalm's SARIF calls the rule "244" and puts TaintedSql in its name; the name
    is what a reader and the CWE table can use."""
    f = next(f for f in by_tool["psalm"] if f["rule_id"] == "TaintedSql")
    assert f["cwe"] == ["CWE-89"]
    assert f["category"] == "sast"
    assert f["file"] == "src/index.php" and f["start_line"] == 6
    assert f["severity"] == "high"
    assert {x["rule_id"] for x in by_tool["psalm"]} == {"TaintedSql", "TaintedShell"}


def test_psalm_type_checking_notes_are_not_findings(raw_dir, ag):
    """The fixture's SARIF also carries a PossiblyInvalidOperand note, as Psalm's
    own does; only what it tags as security is a finding."""
    import json
    doc = json.loads((raw_dir / "psalm.sarif").read_text())
    ids = {r["ruleId"] for r in doc["runs"][0]["results"]}
    assert len(ids) == 3, "the fixture must contain the note for this test to mean anything"
    assert len(ag.parse_sarif(doc, "psalm")) == 2


def test_pmd_never_claims_high(ag):
    """Its priorities 1-2 arrive as SARIF 'error', which reads as high everywhere
    else. PMD is the least precise tool here, so it is held at medium."""
    doc = {"runs": [{"tool": {"driver": {"name": "PMD", "rules": [
        {"id": "SomeRule", "properties": {"priority": 1}}]}},
        "results": [{"ruleId": "SomeRule", "level": "error",
                     "message": {"text": "m"}, "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "file:///src/A.java"},
                         "region": {"startLine": 3}}}]}]}]}
    assert ag.parse_sarif(doc, "pmd")[0]["severity"] == "medium"
    assert ag.parse_sarif(doc, "semgrep")[0]["severity"] == "high", "only PMD is capped"


def test_gitleaks_is_categorised_as_a_secret(by_tool):
    f = by_tool["gitleaks"][0]
    assert f["category"] == "secrets"
    assert f["file"] == "src/app.py" and f["start_line"] == 7


def test_paths_from_every_tool_agree(by_tool):
    """file:///src/…, /src/… and src/… all name one file. If they do not reduce
    to the same string, nothing on that file can ever correlate."""
    on_app_py = {f["tool"] for fs in by_tool.values() for f in fs
                 if f["file"] == "src/app.py"}
    assert {"semgrep", "gosec", "bandit", "bearer", "gitleaks", "trufflehog"} <= on_app_py


# ---------------------------------------------------------------------------
# native JSON
# ---------------------------------------------------------------------------

def test_trivy_keeps_the_package_triple(by_tool):
    """Trivy's own SARIF flattens this away, which is why the JSON is parsed."""
    f = by_tool["trivy"][0]
    assert f["category"] == "sca"
    assert f["package"]["name"] == "requests"
    assert f["package"]["version"] == "2.19.1"
    assert f["package"]["fixed"] == "2.31.0"
    assert f["fix"] == "2.31.0"
    assert f["cve"] == ["CVE-2023-32681"]
    assert f["severity"] == "medium"


def test_grype_reads_the_fix_and_the_related_ghsa(by_tool):
    f = by_tool["grype"][0]
    assert f["package"]["name"] == "requests"
    assert f["fix"] == "2.31.0"
    assert f["cve"] == ["CVE-2023-32681"]
    assert f["ghsa"] == ["GHSA-j8r2-6x86-q33q"]


def test_osv_names_the_advisory_by_ghsa_but_keeps_the_cve_alias(by_tool):
    """Alias resolution is what lets this meet Trivy's CVE-named finding."""
    f = by_tool["osv"][0]
    assert f["rule_id"] == "GHSA-j8r2-6x86-q33q"
    assert f["cve"] == ["CVE-2023-32681"]
    assert f["fix"] == "2.31.0"
    assert f["severity"] == "medium", "from the group's max_severity of 6.1"


def test_trufflehog_redacts_the_secret_and_keeps_a_digest(by_tool):
    """The raw credential must never reach the report — but two scanners still
    need something to agree on."""
    f = by_tool["trufflehog"][0]
    assert f["category"] == "secrets"
    assert f["extra"]["verified"] is False
    assert f["severity"] == "high", "unverified is high; verified would be critical"
    assert len(f["extra"]["secret_digest"]) == 16
    assert f["snippet"] == f"<redacted:{f['extra']['secret_digest']}>"
    assert "AKIA" not in json.dumps(f), "the credential itself must not survive parsing"


def test_a_malformed_trufflehog_line_is_skipped_not_fatal(by_tool):
    """NDJSON from a tool that also writes progress lines to the same stream."""
    assert len(by_tool["trufflehog"]) == 1


# ---------------------------------------------------------------------------
# robustness
# ---------------------------------------------------------------------------

def test_an_empty_tool_file_is_survivable(ag, tmp_path):
    (tmp_path / "semgrep.sarif").write_text("")
    (tmp_path / "trivy.json").write_text("")
    findings, runs, seen = ag.load_all(str(tmp_path))
    assert findings == [] and runs == [] and seen == []


def test_truncated_json_does_not_kill_the_run(ag, tmp_path, capsys):
    """One tool killed mid-write must not cost the other thirteen their report."""
    (tmp_path / "semgrep.sarif").write_text('{"runs": [')
    (tmp_path / "hadolint.sarif").write_text(json.dumps({
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "hadolint", "rules": []}},
                  "results": [{"ruleId": "DL3008", "message": {"text": "Pin versions."},
                               "locations": []}]}]}))
    findings, _runs, seen = ag.load_all(str(tmp_path))
    assert seen == ["hadolint"]
    assert len(findings) == 1
    assert "could not parse" in capsys.readouterr().err


def test_sarif_with_no_results_is_not_an_error(ag):
    doc = {"version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}}, "results": []}]}
    assert ag.parse_sarif(doc, "semgrep") == []


def test_a_result_with_no_location_still_parses(ag):
    doc = {"version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}},
                     "results": [{"ruleId": "R1", "message": {"text": "no location"}}]}]}
    f = ag.parse_sarif(doc, "semgrep")[0]
    assert f["file"] == "" and f["start_line"] == 0


def test_a_rule_referenced_only_by_index_is_resolved(ag):
    """Some tools omit ruleId and give ruleIndex instead."""
    doc = {"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "t", "rules": [
            {"id": "R0", "shortDescription": {"text": "irrelevant"}},
            {"id": "R1", "shortDescription": {"text": "SQL injection found"},
             "properties": {"tags": ["CWE-89"]}}]}},
        "results": [{"ruleIndex": 1, "message": {"text": "m"}}]}]}
    f = ag.parse_sarif(doc, "t")[0]
    assert f["cwe"] == ["CWE-89"]


def test_dot_files_and_logs_in_raw_are_ignored(ag, tmp_path):
    """raw/ holds .semgrep.log, .status.* and .source alongside the real output."""
    (tmp_path / ".semgrep.log").write_text("some log output")
    (tmp_path / ".status.semgrep").write_text("semgrep\tok\t30\t1")
    findings, _runs, seen = ag.load_all(str(tmp_path))
    assert findings == [] and seen == []


def test_an_absent_sbom_is_reported_as_zero_components(ag, tmp_path):
    """Syft is not always among the selected tools; that is not a failure."""
    assert ag.load_sbom(str(tmp_path)) == {"components": 0, "by_ecosystem": {}}


def test_the_sbom_is_counted_by_ecosystem(ag, raw_dir):
    sbom = ag.load_sbom(str(raw_dir))
    assert sbom["components"] == 2
    assert sbom["by_ecosystem"] == {"pypi": 1, "npm": 1}
