# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""The shared aggregator, end to end, on a dastkit scan.

These run `main()` exactly as the container does, against a results directory
laid out the way a real scan leaves one — and they assert the things that make
the two toolkits' reports one report: the same file set, the same schema, the
same scoring, and the same two editions.
"""
import json
import re

import pytest

from conftest import read


@pytest.fixture
def run(ag, results_dir, monkeypatch):
    def _run(*extra):
        monkeypatch.setattr(
            "sys.argv", ["aggregate.py", "--results", str(results_dir), *extra])
        return ag.main(), results_dir
    return _run


# ---------------------------------------------------------------------------
# the file set
# ---------------------------------------------------------------------------

def test_every_documented_output_file_is_written(run):
    rc, out = run()
    assert rc == 0
    for name in ("findings/findings.json", "findings/summary.json", "findings/dastkit.sarif",
                 "findings/summary.md", "report.html", "report-printable.html",
                 "report-full.html"):
        assert (out / name).is_file(), f"{name} was not written"
        assert (out / name).stat().st_size > 0


def test_the_sarif_is_named_for_this_kit_and_not_the_other(run):
    _rc, out = run()
    assert (out / "findings" / "dastkit.sarif").is_file()
    assert not (out / "findings" / "sastkit.sarif").exists()
    doc = read(out / "findings" / "dastkit.sarif")
    assert doc["runs"][0]["tool"]["driver"]["name"] == "dastkit"
    assert doc["version"] == "2.1.0"


def test_a_dynamic_scan_writes_no_merged_sarif(run):
    """merged.sarif is every tool's own SARIF, and no DAST tool emits any."""
    _rc, out = run()
    assert not (out / "findings" / "merged.sarif").exists()


def test_a_missing_raw_directory_is_an_error_not_a_crash(ag, tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["aggregate.py", "--results", str(tmp_path)])
    assert ag.main() == 1


def test_the_kit_comes_from_the_manifest(ag, tmp_path, monkeypatch):
    """Without a manifest the directory reads as a sastkit tree, which is what
    every results directory written before the field existed actually is."""
    raw = tmp_path / "raw"
    raw.mkdir()
    monkeypatch.setattr("sys.argv", ["aggregate.py", "--results", str(tmp_path)])
    assert ag.main() == 0
    assert read(tmp_path / "findings" / "summary.json")["kit"] == "sastkit"
    assert (tmp_path / "findings" / "sastkit.sarif").is_file()


def test_an_unknown_kit_is_a_warning_not_a_crash(ag, tmp_path, monkeypatch):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "_manifest.json").write_text('{"kit": "nosuchkit"}')
    monkeypatch.setattr("sys.argv", ["aggregate.py", "--results", str(tmp_path)])
    assert ag.main() == 0
    assert read(tmp_path / "findings" / "summary.json")["kit"] == "sastkit"


# ---------------------------------------------------------------------------
# the summary
# ---------------------------------------------------------------------------

def test_the_summary_describes_the_target_not_a_repository(run):
    _rc, out = run()
    summary = read(out / "findings" / "summary.json")
    assert summary["kit"] == "dastkit"
    assert summary["subject"] == "www.example.com"
    assert summary["subject_label"] == "Target"
    assert summary["scope"] == "web,email,dns,tls"
    # The historical key is kept so that anything reading either kit's output
    # keeps working.
    assert summary["repository"] == summary["subject"]


def test_the_counts_add_up(run):
    _rc, out = run()
    doc = read(out / "findings" / "findings.json")
    summary, findings = doc["summary"], doc["findings"]
    assert summary["total"] == len(findings)
    assert sum(summary["by_severity"].values()) == len(findings)
    assert summary["corroborated"] == sum(1 for f in findings if f["corroboration"] >= 2)
    assert summary["single_source"] == summary["total"] - summary["corroborated"]
    assert summary["grade"] in list("ABCDF")
    assert 0 <= summary["risk_score"] <= 100


def test_tool_health_is_rolled_up_from_the_task_list(run):
    """A tool runs once per host, so it has several outcomes rather than one.
    The rollup is pessimistic on purpose: any failure means incomplete cover."""
    _rc, out = run()
    status = {t["tool"]: t for t in read(out / "findings" / "summary.json")["tool_status"]}
    # probe succeeded and nmap-mail failed; both report as nmap.
    assert status["nmap"]["status"] == "failed"
    assert status["nmap"]["tasks"] == 3
    assert "nmap-mail" in status["nmap"]["detail"], "it says which task failed"
    assert status["zap"]["status"] == "skipped" or status["zap"]["status"] == "ok"
    assert status["dnstwist"]["status"] == "ok"


def test_a_tool_that_did_not_finish_is_named_in_both_editions(run):
    _rc, out = run()
    for name in ("report.html", "report-printable.html"):
        page = (out / name).read_text()
        assert "Incomplete coverage" in page, f"{name} hides a failed tool"
        assert "nmap (failed)" in page


def test_agreement_is_reported_by_host(run):
    _rc, out = run()
    summary = read(out / "findings" / "summary.json")
    agreement = {a["where"]: a for a in summary["agreement"]}
    assert agreement, "nothing was compared"
    corroborated = [a for a in summary["agreement"] if a["corroborated"]]
    assert corroborated, "no location was corroborated by two tools"
    assert all(len(a["tools"]) >= 2 for a in corroborated)


# ---------------------------------------------------------------------------
# correlation and scoring
# ---------------------------------------------------------------------------

def test_two_tools_finding_one_sql_injection_become_one_finding(run):
    """ZAP calls it CWE-89 at /search and Nuclei calls it CWE-89 at /search?id=1.
    The query string has to be dropped and the CWE compared for them to meet."""
    _rc, out = run()
    findings = read(out / "findings" / "findings.json")["findings"]
    hits = [f for f in findings if "sql injection" in f["title"].lower()]
    assert len(hits) == 1, "the injection did not collapse to one finding"
    assert sorted(hits[0]["tools"]) == ["nuclei", "zap"]
    assert hits[0]["corroboration"] == 2


def test_a_corroborated_finding_outscores_the_same_finding_alone(ag):
    def cluster(tools, severity="high", **kw):
        return [ag.new_finding(t, severity=severity, category="web",
                               title="SQL injection", cwe=["CWE-89"], **kw)
                for t in tools]
    alone = ag.score(cluster(["zap"]))
    together = ag.score(cluster(["zap", "nuclei"]))
    assert together > alone


def test_a_captured_response_is_worth_something(ag):
    """It is the difference between 'the target might' and 'the target did'."""
    base = [ag.new_finding("zap", severity="medium", category="web", title="x")]
    with_proof = [ag.new_finding("zap", severity="medium", category="web", title="x",
                                 response="HTTP/1.1 200 OK\nroot:x:0:0")]
    assert ag.score(with_proof) == ag.score(base) + 6


def test_the_noisiest_tool_alone_on_a_low_finding_is_scored_down(ag):
    lone_nikto = [ag.new_finding("nikto", severity="low", category="web", title="x")]
    lone_testssl = [ag.new_finding("testssl.sh", severity="low", category="email", title="x")]
    assert ag.score(lone_nikto) < ag.score(lone_testssl)


def test_two_ports_on_one_host_are_two_findings(ag):
    """Their titles are nearly identical, so only the location keeps them apart."""
    findings = [
        ag.new_finding("nmap", category="probe", severity="info",
                       title="Open port 80/http", host="h.example.com",
                       url="h.example.com:80", file="h.example.com:80"),
        ag.new_finding("nuclei", category="probe", severity="info",
                       title="Open port 8080/http", host="h.example.com",
                       url="h.example.com:8080", file="h.example.com:8080"),
    ]
    assert len(ag.correlate(findings)) == 2


def test_the_location_key_reduces_the_ways_tools_spell_one_endpoint(ag):
    key = ag.dyn_location_key
    canonical = key({"url": "https://Www.Example.com/a/", "host": ""})
    for spelling in ("http://www.example.com/a", "www.example.com:443/a",
                     "https://www.example.com/a?id=1#top", "https://www.example.com:80/a/"):
        assert key({"url": spelling, "host": ""}) == canonical, spelling


def test_two_tools_are_never_merged_with_themselves(ag):
    """Two Nuclei templates firing on one URL are two findings, not one."""
    findings = [
        ag.new_finding("nuclei", category="web", severity="medium", title="Thing A",
                       cwe=["CWE-89"], url="https://h/x", file="https://h/x", host="h"),
        ag.new_finding("nuclei", category="web", severity="medium", title="Thing B",
                       cwe=["CWE-89"], url="https://h/x", file="https://h/x", host="h"),
    ]
    assert len(ag.correlate(findings)) == 2


# ---------------------------------------------------------------------------
# CVSS
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("vector,expected", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
])
def test_the_base_score_matches_the_published_formula(ag, vector, expected):
    assert ag.cvss3_base_score(vector) == expected


@pytest.mark.parametrize("vector", ["", None, "nonsense", "CVSS:3.1/AV:N",
                                    "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])
def test_no_score_is_invented_for_an_incomplete_vector(ag, vector):
    assert ag.cvss3_base_score(vector) is None


def test_the_score_reaches_the_report(run):
    _rc, out = run()
    findings = read(out / "findings" / "findings.json")["findings"]
    scored = [f for f in findings if f["cvss_score"] is not None]
    assert scored, "the CVSS vector in the fixture produced no score"
    assert read(out / "findings" / "summary.json")["cvss_max"] == 9.8
    assert "CVSS" in (out / "report.html").read_text()


# ---------------------------------------------------------------------------
# the two editions
# ---------------------------------------------------------------------------

def test_no_template_token_survives_into_either_edition(run):
    _rc, out = run()
    for name in ("report.html", "report-printable.html"):
        page = (out / name).read_text()
        assert not re.search(r"__[A-Z_]+__", page), f"{name} has an unreplaced token"


def test_the_interactive_edition_carries_its_data_as_valid_json(run):
    _rc, out = run()
    page = (out / "report.html").read_text()
    match = re.search(r"const DATA = (\[.*?\]);\n", page, re.S)
    assert match, "the report has no data"
    rows = json.loads(match.group(1).replace("<\\/", "</"))
    assert len(rows) == read(out / "findings" / "summary.json")["total"]


def test_the_editions_link_to_each_other(run):
    _rc, out = run()
    assert 'href="report-printable.html"' in (out / "report.html").read_text()
    assert 'href="report.html"' in (out / "report-printable.html").read_text()


def test_the_printable_edition_has_no_script_and_nothing_hidden(run):
    """On paper a filter silently hides evidence and a collapsed row prints as
    nothing at all, so this edition has neither."""
    _rc, out = run()
    page = (out / "report-printable.html").read_text()
    assert "<script" not in page
    assert "<details" not in page
    assert "<input" not in page and "<button" not in page


def test_the_printable_edition_carries_the_evidence_itself(run):
    _rc, out = run()
    page = (out / "report-printable.html").read_text()
    assert "<h5>Request</h5>" in page
    assert "<h5>Response</h5>" in page
    assert "<h5>Reproduce</h5>" in page
    assert "<h5>Recommendation</h5>" in page
    assert "root:x:0:0" in page, "the proof is on the page, not behind a link"


def test_findings_are_numbered_so_a_printed_copy_can_be_cited(run):
    _rc, out = run()
    page = (out / "report-printable.html").read_text()
    assert re.search(r'id="[CHMLI]-\d\d"', page)


def test_the_dynamic_edition_does_not_talk_about_source_code(run):
    _rc, out = run()
    page = (out / "report-printable.html").read_text()
    assert "read-only copy of the repository" not in page
    assert "against the live target" in page
    assert "Static analysis cannot see" not in page


def test_the_type_filter_offers_only_the_categories_present(run):
    _rc, out = run()
    page = (out / "report.html").read_text()
    assert 'data-cat="web"' in page
    assert 'data-cat="email"' in page
    assert 'data-cat="sca"' not in page, "a filter that can never match is furniture"


# ---------------------------------------------------------------------------
# references
# ---------------------------------------------------------------------------

def test_every_link_the_kit_chooses_is_on_the_trusted_host_list(ag, run):
    import urllib.parse
    _rc, out = run()
    for finding in read(out / "findings" / "findings.json")["findings"]:
        for ref in finding["references"]:
            if ref["kind"] == "tool":
                continue
            host = urllib.parse.urlparse(ref["url"]).netloc
            assert host in ag.TRUSTED_HOSTS, f"{host} is not a trusted source"


def test_mail_findings_link_to_the_rfc_that_defines_them(run):
    _rc, out = run()
    findings = read(out / "findings" / "findings.json")["findings"]
    dmarc = next(f for f in findings if "DMARC policy is p=none" in f["title"])
    urls = [r["url"] for r in dmarc["references"]]
    assert any("rfc7489" in u for u in urls)


def test_a_scanner_supplied_link_is_passed_through_and_labelled(run):
    _rc, out = run()
    findings = read(out / "findings" / "findings.json")["findings"]
    refs = [r for f in findings for r in f["references"] if r["kind"] == "tool"]
    assert refs, "the tools' own references were dropped"
    assert all(r["label"].startswith(("Reference (", "Rule documentation (")) for r in refs)


# ---------------------------------------------------------------------------
# gating
# ---------------------------------------------------------------------------

def test_the_gate_trips_on_a_finding_at_or_above_the_threshold(run):
    assert run("--fail-on", "critical")[0] == 2
    assert run("--fail-on", "high")[0] == 2


def test_the_gate_is_off_by_default(run):
    assert run()[0] == 0


def test_min_confidence_drops_lone_low_scoring_findings(run):
    _rc, out = run()
    before = read(out / "findings" / "summary.json")["total"]
    _rc, out = run("--min-confidence", "60")
    after = read(out / "findings" / "summary.json")["total"]
    assert after < before


def test_min_confidence_never_drops_a_corroborated_finding(run):
    _rc, out = run("--min-confidence", "100")
    findings = read(out / "findings" / "findings.json")["findings"]
    assert any(f["corroboration"] >= 2 for f in findings)


def test_the_interactive_script_has_no_broken_string_literals(run):
    """The template is an unescaped Python triple-quoted string, so a bare \\n
    written for JavaScript lands in the page as a real newline, ends the string
    literal mid-line and kills the whole script — details then never open."""
    _rc, out = run()
    page = (out / "report.html").read_text()
    script = re.search(r"<script>(.*?)</script>", page, re.S)
    assert script, "the report has no inline script"
    for lineno, line in enumerate(script.group(1).splitlines(), 1):
        for quote in ("'", '"'):
            unescaped = len(re.findall(r"(?<!\\)" + quote, line))
            assert unescaped % 2 == 0, f"unterminated {quote} literal on script line {lineno}: {line}"


def test_a_captured_response_cannot_end_the_interactive_script(run):
    """A dynamic finding carries whole HTTP responses, and a real page contains
    "</script>", "<!--" and "<script". Left unescaped those drive the HTML
    tokeniser into script-data-escaped and then double-escaped state, where the
    block's own closing tag stops closing it: the rest of the document is
    swallowed as script text, nothing parses, and report.html renders the
    summary cards above an empty findings table — which is exactly what
    report-printable.html, having no script at all, does not do."""
    _rc, out = run()
    page = (out / "report.html").read_text()
    body = page[page.index("<script>") + len("<script>"):page.index("</script>")]
    for hazard in ("<!--", "<script", "</script"):
        assert hazard not in body, f"{hazard!r} reaches the page unescaped"
