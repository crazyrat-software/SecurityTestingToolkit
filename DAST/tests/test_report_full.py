# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""Scan timestamps, the severity filter and report-full.html for a dynamic scan.

report-full.html is the interactive report plus each finding's captured evidence
laid out in full. It is the edition Claude triage reads, so what it carries - and
what it masks - is worth pinning down.
"""
import json
import re

import pytest


@pytest.fixture
def run(ag, results_dir, monkeypatch):
    def _run(*extra):
        monkeypatch.setattr(
            "sys.argv", ["aggregate.py", "--results", str(results_dir), *extra])
        return ag.main(), results_dir
    return _run


def _findings(out):
    return json.loads((out / "findings" / "findings.json").read_text())


def _const(page, name):
    return json.loads(re.search(r"^const %s = (.*);$" % name, page, re.M).group(1))


# ---------------------------------------------------------------------------
# timestamps
# ---------------------------------------------------------------------------

def test_the_scan_timestamp_reaches_every_artifact(run, results_dir):
    manifest = results_dir / "raw" / "_manifest.json"
    doc = json.loads(manifest.read_text())
    doc.update(timestamp="example.com-20261016", started_at="2026-10-16T13:03:49Z",
               finished_at="2026-10-16T13:05:00Z")
    manifest.write_text(json.dumps(doc))
    _rc, out = run()
    summary = json.loads((out / "findings" / "summary.json").read_text())
    assert summary["scan_started_at"] == "2026-10-16T13:03:49Z"
    for name in ("report.html", "report-printable.html", "report-full.html", "findings/summary.md"):
        assert "2026-10-16T13:03:49Z" in (out / name).read_text(), name
    sarif = json.loads((out / "findings" / "dastkit.sarif").read_text())
    assert sarif["runs"][0]["invocations"][0]["startTimeUtc"] == "2026-10-16T13:03:49Z"


# ---------------------------------------------------------------------------
# severity filter
# ---------------------------------------------------------------------------

def test_only_the_chosen_severities_are_reported_and_the_gate_still_sees_all(run):
    rc, out = run("--severities", "critical,high", "--fail-on", "info")
    findings = _findings(out)["findings"]
    assert findings and {f["severity"] for f in findings} <= {"critical", "high"}
    assert rc == 2
    flt = _findings(out)["summary"]["filter"]
    assert flt["severities"] == ["critical", "high"] and sum(flt["hidden"].values()) > 0


def test_every_edition_says_what_the_filter_left_out(run):
    _rc, out = run("--severities", "critical")
    for name in ("report.html", "report-printable.html", "report-full.html", "findings/summary.md"):
        assert "below the reporting level" in (out / name).read_text(), name


def test_no_filter_means_no_notice(run):
    _rc, out = run()
    assert "below the reporting level" not in (out / "report.html").read_text()


def test_a_bad_severity_is_a_usage_error(run):
    with pytest.raises(SystemExit) as exc:
        run("--severities", "urgent")
    assert exc.value.code == 2


# ---------------------------------------------------------------------------
# the three editions
# ---------------------------------------------------------------------------

def test_a_scan_writes_the_standard_printable_and_full_editions(run):
    _rc, out = run()
    for name in ("report.html", "report-printable.html", "report-full.html"):
        assert (out / name).stat().st_size > 0
    assert not (out / "report-triaged.html").exists()


def test_no_full_report_flag_skips_it(run):
    _rc, out = run("--no-full-report")
    assert not (out / "report-full.html").exists()
    assert (out / "report.html").is_file()


def test_the_standard_edition_carries_no_evidence_layout(run):
    _rc, out = run()
    assert _const((out / "report.html").read_text(), "CODE") == {}
    assert _const((out / "report-full.html").read_text(), "CODE") != {}


def test_the_full_edition_lays_out_request_response_and_reproduction(run):
    _rc, out = run()
    page = (out / "report-full.html").read_text()
    code = _const(page, "CODE")
    findings = {f["id"]: f for f in _const(page, "DATA")}
    sample = next(i for i, f in findings.items() if f["response"] and i in code)
    block = code[sample]
    assert "Evidence — " in block and 'class="cl gap"' in block
    assert ">Response<" in block
    first = findings[sample]["response"].splitlines()[0]
    assert first[:40].replace("&", "&amp;").replace("<", "&lt;") in block


def test_findings_without_evidence_have_no_block(run):
    _rc, out = run()
    page = (out / "report-full.html").read_text()
    code = _const(page, "CODE")
    for f in _const(page, "DATA"):
        has = f["response"] or f["request"] or f["repro"] or f["evidence"]
        assert bool(has) == (f["id"] in code), f["title"]


def test_the_full_edition_says_to_handle_it_like_a_credential(run):
    _rc, out = run()
    assert "like a credential" in (out / "report-full.html").read_text()


def test_evidence_is_not_shown_twice(run):
    _rc, out = run()
    assert "const laidOut=!!CODE[r.id]" in (out / "report-full.html").read_text()


def test_the_printable_full_edition_lays_the_evidence_out_once(ag, tmp_path):
    r = ag.new_finding("zap", category="web", severity="high", title="x", host="h",
                       url="https://h/", file="https://h/", response="HTTP/1.1 200 OK\nBODY-MARK",
                       request="GET / HTTP/1.1")
    merged = [ag.merge_cluster(c) for c in ag.correlate([r])]
    snippets = ag.build_snippets(merged, ag.SourceTree(""), 0, 60, True, dynamic=True)
    summary = ag.summarise(merged, {"kit": "dastkit", "repository": "h", "languages": "web",
                                    "duration_seconds": 0, "generated_at": "now"},
                           {"components": 0, "by_ecosystem": {}}, [])
    ag.write_printable_html(str(tmp_path / "p.html"), summary, merged, snippets=snippets)
    page = (tmp_path / "p.html").read_text()
    assert page.count("BODY-MARK") == 1 and "Full edition" in page and "Evidence — https://h/" in page


def test_matched_response_lines_are_highlighted(ag):
    r = {"evidence": ["phpinfo()"], "request": "GET /phpinfo.php HTTP/1.1",
         "response": "HTTP/1.1 200 OK\nContent-Type: text/html\n<h1>phpinfo()</h1>",
         "repro": "curl -i https://h/phpinfo.php", "url": "https://h/phpinfo.php",
         "host": "h", "category": "web", "cwe": []}
    snip = ag.build_evidence_snippet(r, 60, True)
    hits = [text for _n, text, hit in snip["lines"] if hit is True]
    assert hits == ["<h1>phpinfo()</h1>"]
    assert [t for _n, t, h in snip["lines"] if h == "gap"] == [
        "Request", "Response", "Reproduce", "Matched by the tools"]


def test_a_long_section_is_cut_and_the_cut_is_stated(ag):
    r = {"evidence": [], "request": "", "response": "\n".join(f"l{i}" for i in range(200)),
         "repro": "", "url": "https://h/", "host": "h", "category": "web", "cwe": []}
    snip = ag.build_evidence_snippet(r, 10, True)
    assert len([1 for _n, _t, h in snip["lines"] if h is not True and h != "gap"]) == 10
    assert "first 10 lines" in snip["note"]


# ---------------------------------------------------------------------------
# secrets on the wire are masked
# ---------------------------------------------------------------------------

SECRET_RESPONSE = ("HTTP/1.1 200 OK\nSet-Cookie: sessionid=9f8e7d6c5b4a39281706f5e4d3c2b1a0; HttpOnly\n"
                   "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n"
                   "X-Api-Key: sk_live_4eC39HqLyjWDarjtT1zdp7dc\n\nbody")


def _snip(ag, redact, **kw):
    r = {"evidence": [], "request": "", "response": SECRET_RESPONSE,
         "repro": "curl -H 'Authorization: Bearer abcdefghijklmnop1234' https://h/",
         "url": "https://h/", "host": "h", "category": "web", "cwe": [], **kw}
    return ag.render_snippet(ag.build_evidence_snippet(r, 60, redact))


def test_cookies_tokens_and_keys_are_masked_by_default(ag):
    block = _snip(ag, True)
    for secret in ("9f8e7d6c5b4a39281706f5e4d3c2b1a0", "eyJhbGciOiJIUzI1NiJ9", "sk_live_4eC39Hq",
                   "abcdefghijklmnop1234"):
        assert secret not in block, secret
    assert "[REDACTED]" in block and "credential-bearing headers" in block
    assert "Set-Cookie" in block, "the header name stays readable"


def test_masking_can_be_switched_off(ag):
    block = _snip(ag, False)
    assert "9f8e7d6c5b4a39281706f5e4d3c2b1a0" in block and "credential-bearing" not in block


def test_a_secrets_finding_has_its_values_masked_too(ag):
    block = _snip(ag, True, category="secrets", cwe=["CWE-798"],
                  response='HTTP/1.1 200 OK\n\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY')
    assert "wJalrXUtnFEMI/K7MDENG" not in block


def test_masking_is_applied_by_the_cli_flag(run):
    _rc, out = run("--no-redact")
    assert (out / "report-full.html").is_file()


# ---------------------------------------------------------------------------
# a hostile response cannot break the page
# ---------------------------------------------------------------------------

def test_a_response_that_closes_the_script_block_does_not_break_the_page(ag, tmp_path):
    hostile = "</script><script>alert(1)</script><!-- <script>"
    r = ag.new_finding("zap", category="web", severity="high", title="x", host="h",
                       url="https://h/", file="https://h/", response=hostile,
                       request="GET / HTTP/1.1")
    merged = [ag.merge_cluster(c) for c in ag.correlate([r])]
    snippets = ag.build_snippets(merged, ag.SourceTree(""), 0, 60, True, dynamic=True)
    summary = ag.summarise(merged, {"kit": "dastkit", "repository": "h", "languages": "web",
                                    "duration_seconds": 0, "generated_at": "now"},
                           {"components": 0, "by_ecosystem": {}}, [])
    path = tmp_path / "full.html"
    ag.write_html(str(path), summary, merged, snippets=snippets)
    page = path.read_text()
    body = page.split("const DATA = ", 1)[1]
    assert "</script><script>alert" not in page
    assert body.count("</script>") >= 1
    assert _const(page, "DATA")[0]["response"] == hostile
    assert "&lt;/script&gt;" in _const(page, "CODE")[merged[0]["id"]]


# ---------------------------------------------------------------------------
# filters and agreement drill-down
# ---------------------------------------------------------------------------

def test_the_interactive_editions_have_the_filter_controls(run):
    _rc, out = run()
    for name in ("report.html", "report-full.html"):
        page = (out / name).read_text()
        for needle in ('id="ftool"', 'id="reset"', 'id="xall"', 'id="count"', 'data-sev="info"',
                       "2+ scanners only", "tr.agree"):
            assert needle in page, (name, needle)


def test_agreement_rows_lead_to_their_findings(run):
    _rc, out = run()
    page = (out / "report.html").read_text()
    assert 'class="agree"' in page and 'data-where="' in page
