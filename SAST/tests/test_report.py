# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""The aggregator end to end: fixtures in, four report files out.

These run `main()` exactly as the container does, against a results directory
laid out the way a real scan leaves one.
"""
import json
import re
import urllib.parse
from html import escape as html_escape

import pytest


@pytest.fixture
def run(ag, results_dir, monkeypatch):
    """Run the aggregator over the fixtures and return (exit code, results dir)."""
    def _run(*extra):
        monkeypatch.setattr(
            "sys.argv", ["aggregate.py", "--results", str(results_dir), *extra])
        return ag.main(), results_dir
    return _run


def _json(path):
    return json.loads(path.read_text())


# ---------------------------------------------------------------------------
# outputs
# ---------------------------------------------------------------------------

def test_every_documented_output_file_is_written(run):
    rc, out = run()
    assert rc == 0
    for name in ("report.html", "report-printable.html", "report-full.html",
                 "findings/findings.json", "findings/summary.json",
                 "findings/sastkit.sarif", "findings/merged.sarif",
                 "findings/summary.md"):
        assert (out / name).is_file(), f"{name} was not written"
        assert (out / name).stat().st_size > 0


def test_run_directory_layout(run):
    """The HTML reports at the root, raw/ for the tools' output, findings/ for
    every other artefact — and nothing else at the root."""
    _rc, out = run()
    assert sorted(p.name for p in out.iterdir()) == [
        "findings", "raw", "report-full.html", "report-printable.html", "report.html"]
    assert not list(out.glob("*.json")) and not list(out.glob("*.sarif"))
    assert not list(out.glob("*.md"))


def test_a_missing_raw_directory_is_an_error_not_a_crash(ag, tmp_path, monkeypatch):
    monkeypatch.setattr("sys.argv", ["aggregate.py", "--results", str(tmp_path)])
    assert ag.main() == 1


# ---------------------------------------------------------------------------
# what correlation produced
# ---------------------------------------------------------------------------

def test_the_three_reports_of_the_command_injection_became_one(run):
    """Semgrep (CWE-94), gosec (CWE-78 at line 43) and Bandit (B602, no CWE) all
    describe one call. Three separate mechanisms have to fire for them to meet."""
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    hits = [f for f in findings if f["file"] == "src/app.py" and f["start_line"] == 42
            and f["category"] == "sast"]
    assert len(hits) == 1, "the command injection did not collapse to one finding"
    assert sorted(hits[0]["tools"]) == ["bandit", "gosec", "semgrep"]
    assert hits[0]["corroboration"] == 3


def test_the_three_advisory_feeds_became_one_finding(run):
    """Trivy names it by CVE, Grype adds the GHSA, OSV names it by GHSA alone."""
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    hits = [f for f in findings if f["category"] == "sca"]
    assert len(hits) == 1
    assert sorted(hits[0]["tools"]) == ["grype", "osv", "trivy"]
    assert hits[0]["package"]["name"] == "requests"
    assert hits[0]["fix"] == "2.31.0"


def test_the_two_secret_scanners_became_one_finding(run):
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    hits = [f for f in findings if f["category"] == "secrets"]
    assert len(hits) == 1
    assert sorted(hits[0]["tools"]) == ["gitleaks", "trufflehog"]


def test_findings_only_one_tool_saw_are_kept(run):
    """The corroborated ones sort first; the rest are demoted, never dropped."""
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    lone = {f["title"] for f in findings if f["corroboration"] == 1}
    assert any("jinja2" in t or "XSS" in t for t in lone), "the lone Semgrep XSS"
    assert any("weak hashing" in t for t in lone), "the lone Bearer MD5"
    assert any("Pin versions" in t for t in lone), "the lone hadolint rule"


def test_corroborated_findings_outrank_single_source_ones_of_equal_severity(run):
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    for severity in ("critical", "high", "medium", "low"):
        band = [f for f in findings if f["severity"] == severity]
        confidences = [f["confidence"] for f in band]
        assert confidences == sorted(confidences, reverse=True), \
            f"{severity} findings are not sorted by confidence"


def test_results_are_sorted_by_severity_first(run):
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    ranks = [["critical", "high", "medium", "low", "info"].index(f["severity"])
             for f in findings]
    assert ranks == sorted(ranks)


# ---------------------------------------------------------------------------
# the summary
# ---------------------------------------------------------------------------

def test_the_summary_counts_agree_with_the_findings(run):
    _rc, out = run()
    doc = _json(out / "findings" / "findings.json")
    summary, findings = doc["summary"], doc["findings"]
    assert summary["total"] == len(findings)
    assert sum(summary["by_severity"].values()) == len(findings)
    assert summary["corroborated"] == sum(1 for f in findings if f["corroboration"] >= 2)
    assert summary["single_source"] == summary["total"] - summary["corroborated"]


def test_summary_json_matches_the_summary_inside_findings_json(run):
    _rc, out = run()
    assert _json(out / "findings" / "summary.json") == _json(out / "findings" / "findings.json")["summary"]


def test_the_sbom_inventory_reaches_the_summary(run):
    _rc, out = run()
    assert _json(out / "findings" / "summary.json")["sbom"]["components"] == 2


def test_a_failed_tool_is_carried_into_the_report(run):
    """Silent partial coverage is the worst failure mode a scanner pipeline has,
    so a crashed tool has to survive all the way to the reader."""
    _rc, out = run()
    statuses = {t["tool"]: t["status"] for t in _json(out / "findings" / "summary.json")["tool_status"]}
    assert statuses["njsscan"] == "failed"
    assert statuses["brakeman"] == "skipped"

    html = (out / "report.html").read_text()
    assert "njsscan" in html
    md = (out / "findings" / "summary.md").read_text()
    assert re.search(r"\|\s*njsscan\s*\|\s*failed\s*\|", md)


def test_the_grade_is_one_of_the_documented_letters(run):
    _rc, out = run()
    summary = _json(out / "findings" / "summary.json")
    assert summary["grade"] in list("ABCDF")
    assert 0 <= summary["risk_score"] <= 100


# ---------------------------------------------------------------------------
# gating
# ---------------------------------------------------------------------------

def test_no_gate_means_exit_zero_however_bad_the_findings(run):
    rc, _out = run("--fail-on", "none")
    assert rc == 0


def test_a_gate_that_is_breached_exits_two(run):
    rc, out = run("--fail-on", "high")
    assert _json(out / "findings" / "summary.json")["by_severity"]["high"] > 0
    assert rc == 2, "documented: exit 2 means the gate failed"


def test_a_gate_above_everything_present_passes(run):
    rc, out = run("--fail-on", "critical")
    assert _json(out / "findings" / "summary.json")["by_severity"]["critical"] == 0
    assert rc == 0


def test_min_confidence_drops_only_single_source_findings(run):
    _rc, out = run("--min-confidence", "95")
    findings = _json(out / "findings" / "findings.json")["findings"]
    assert findings, "corroborated findings must survive any threshold"
    assert all(f["corroboration"] >= 2 for f in findings)


def test_min_confidence_zero_suppresses_nothing(run):
    _rc, out = run("--min-confidence", "0")
    everything = _json(out / "findings" / "summary.json")["total"]
    _rc, out = run("--min-confidence", "95")
    assert _json(out / "findings" / "summary.json")["total"] < everything


# ---------------------------------------------------------------------------
# SARIF for code scanning
# ---------------------------------------------------------------------------

def test_the_sarif_is_structurally_valid(run):
    _rc, out = run()
    doc = _json(out / "findings" / "sastkit.sarif")
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    run_doc = doc["runs"][0]
    assert run_doc["tool"]["driver"]["name"] == "sastkit"
    assert len(run_doc["results"]) == _json(out / "findings" / "summary.json")["total"]


def test_every_sarif_result_resolves_to_a_declared_rule(run):
    """GitHub silently drops results whose ruleIndex does not resolve."""
    _rc, out = run()
    run_doc = _json(out / "findings" / "sastkit.sarif")["runs"][0]
    rules = run_doc["tool"]["driver"]["rules"]
    for res in run_doc["results"]:
        assert 0 <= res["ruleIndex"] < len(rules)
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]


def test_sarif_locations_are_one_based(run):
    """A startLine of 0 is invalid SARIF and is rejected on upload."""
    _rc, out = run()
    for res in _json(out / "findings" / "sastkit.sarif")["runs"][0]["results"]:
        region = res["locations"][0]["physicalLocation"]["region"]
        assert region["startLine"] >= 1
        assert region["endLine"] >= region["startLine"]


def test_sarif_levels_are_from_the_permitted_set(run):
    _rc, out = run()
    for res in _json(out / "findings" / "sastkit.sarif")["runs"][0]["results"]:
        assert res["level"] in ("error", "warning", "note", "none")


def test_the_sarif_message_carries_the_corroboration(run):
    """The point of the report, visible on a GitHub annotation."""
    _rc, out = run()
    messages = [r["message"]["text"] for r in _json(out / "findings" / "sastkit.sarif")["runs"][0]["results"]]
    assert any("confidence" in m and "3 tool(s)" in m for m in messages)


def test_fingerprints_are_stable_across_runs(run):
    """GitHub deduplicates alerts on partialFingerprints; unstable ones make
    every scan look like a fresh wave of alerts."""
    _rc, out = run()
    first = [r["partialFingerprints"]["sastkitId"]
             for r in _json(out / "findings" / "sastkit.sarif")["runs"][0]["results"]]
    _rc, out = run()
    second = [r["partialFingerprints"]["sastkitId"]
              for r in _json(out / "findings" / "sastkit.sarif")["runs"][0]["results"]]
    assert first == second
    assert len(set(first)) == len(first), "fingerprints must be unique per finding"


def test_merged_sarif_keeps_every_tools_original_run(run):
    _rc, out = run()
    runs = _json(out / "findings" / "merged.sarif")["runs"]
    names = {r["tool"]["driver"]["name"] for r in runs}
    assert names == {"semgrep", "gosec", "Bandit", "bearer", "hadolint", "gitleaks", "PMD", "Psalm"}


# ---------------------------------------------------------------------------
# human-readable output
# ---------------------------------------------------------------------------

def test_the_html_report_is_self_contained(run):
    """It has to open from a file:// URL on a laptop with no network: every
    style and script inline, no fonts, no CDN, no images fetched at render."""
    _rc, out = run()
    html = (out / "report.html").read_text()
    assert html.lstrip().startswith("<!doctype html>")
    assert "<script>" in html, "the interactive filtering is inline"
    for pattern in ("<link ", "<script src=", "@import", "src=\"http", "src=\'http"):
        assert pattern not in html, f"the report pulls in an external asset: {pattern}"


def test_no_credential_reaches_the_html_report(run):
    _rc, out = run()
    assert "AKIAIOSFODNN7EXAMPLE" not in (out / "report.html").read_text()
    assert "AKIAIOSFODNN7EXAMPLE" not in (out / "findings" / "findings.json").read_text()


def test_the_markdown_summary_is_a_usable_pr_comment(run):
    _rc, out = run()
    md = (out / "findings" / "summary.md").read_text()
    assert md.startswith("# Security scan — fixture-app")
    assert "## Severity" in md
    assert "## Confidence" in md
    assert "## Tool health" in md
    assert "Corroborated by 2+ independent tools" in md


def test_report_generation_is_deterministic(run):
    """Two aggregations of one raw directory must agree, or nothing downstream —
    fingerprints, diffs, baselines — can be trusted."""
    _rc, out = run()
    first = (out / "findings" / "findings.json").read_text()
    _rc, out = run()
    assert (out / "findings" / "findings.json").read_text() == first


# ---------------------------------------------------------------------------
# references
# ---------------------------------------------------------------------------

def _all_refs(findings):
    return [ref for f in findings for ref in f["references"]]


def test_every_finding_carries_at_least_one_reference(run):
    """A finding the reader cannot get from to an authority is a dead end."""
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    for f in findings:
        assert f["references"], f"no reference for: {f['title']}"


def test_a_cve_points_at_both_registries(run):
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    withcve = [f for f in findings if f["cve"]]
    assert withcve, "the fixtures carry a CVE"
    for f in withcve:
        urls = {r["url"] for r in f["references"] if r["kind"] == "cve"}
        for cve in f["cve"]:
            assert f"https://www.cve.org/CVERecord?id={cve}" in urls
            assert f"https://nvd.nist.gov/vuln/detail/{cve}" in urls


def test_a_ghsa_points_at_the_github_advisory_database(run):
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    withghsa = [f for f in findings if f["ghsa"]]
    assert withghsa, "the fixtures carry a GHSA"
    for f in withghsa:
        urls = {r["url"] for r in f["references"]}
        for ghsa in f["ghsa"]:
            assert f"https://github.com/advisories/{ghsa}" in urls


def test_a_cwe_points_at_mitre(run):
    _rc, out = run()
    for f in _json(out / "findings" / "findings.json")["findings"]:
        urls = {r["url"] for r in f["references"] if r["kind"] == "cwe"}
        for cwe in f["cwe"]:
            number = cwe.split("-")[-1]
            assert f"https://cwe.mitre.org/data/definitions/{number}.html" in urls


def test_every_finding_gets_remediation_guidance(run):
    """Naming the defect is half the job; the category fallback covers the rest."""
    _rc, out = run()
    for f in _json(out / "findings" / "findings.json")["findings"]:
        assert any(r["kind"] == "guidance" for r in f["references"]), \
            f"no guidance for: {f['title']}"


def test_a_dependency_finding_links_to_the_advisory_databases(run):
    _rc, out = run()
    sca = [f for f in _json(out / "findings" / "findings.json")["findings"] if f["package"]]
    assert sca
    for f in sca:
        pkg = f["package"]["name"]
        urls = " ".join(r["url"] for r in f["references"] if r["kind"] == "package")
        assert "osv.dev/list" in urls and pkg in urls


def test_every_link_sastkit_chooses_is_on_the_trusted_host_list(ag, run):
    """The one guarantee behind the reference tables. A tool's own help URI is
    exempt — it is passed through, not chosen, and is labelled with its host."""
    _rc, out = run()
    for ref in _all_refs(_json(out / "findings" / "findings.json")["findings"]):
        if ref["kind"] == "tool":
            continue
        host = urllib.parse.urlparse(ref["url"]).netloc
        assert host in ag.TRUSTED_HOSTS, f"{host} is not a trusted source: {ref['url']}"


def test_every_link_is_https(run):
    _rc, out = run()
    for ref in _all_refs(_json(out / "findings" / "findings.json")["findings"]):
        if ref["kind"] == "tool":
            continue
        assert ref["url"].startswith("https://"), ref["url"]


def test_no_guidance_url_is_generated_from_a_slug(ag):
    """Identifier URLs interpolate; guidance URLs must not, because a guessed
    documentation path 404s silently and there is no network to check it."""
    urls = [u for _cwes, links in ag.GUIDANCE for _label, u in links]
    urls += [u for links in ag.CATEGORY_GUIDANCE.values() for _label, u in links]
    assert urls
    for url in urls:
        assert url.startswith("https://")
        assert "{" not in url and "}" not in url


def test_guidance_prefers_the_most_specific_weakness_family(ag):
    """CWE-532 is a secret in a log file: a secrets problem before a logging one."""
    labels = [lab for lab, _u in ag.guidance_for(["CWE-532"], "sast", [], "")]
    assert any("secrets" in lab.lower() for lab in labels)
    labels = [lab for lab, _u in ag.guidance_for(["CWE-89"], "sast", [], "")]
    assert any("SQL" in lab for lab in labels)


def test_guidance_falls_back_to_the_category_when_no_cwe_matches(ag):
    assert ag.guidance_for([], "sca", [], "")
    assert ag.guidance_for(["CWE-9999"], "secrets", [], "")
    assert ag.guidance_for([], "iac", ["hadolint"], "Dockerfile")[0][0].endswith("Docker security")


def test_a_package_reference_survives_an_unknown_ecosystem(ag):
    """Three tools spell every ecosystem differently; an unrecognised one must
    still produce a usable OSV search rather than a broken link."""
    refs = ag.package_references({"name": "left-pad", "ecosystem": "not-a-real-ecosystem"})
    assert len(refs) == 1
    assert refs[0][1].startswith("https://osv.dev/list?q=left-pad")
    assert "ecosystem=" not in refs[0][1]


def test_package_names_are_url_encoded(ag):
    refs = dict((label, url) for label, url in
                ag.package_references({"name": "laravel/framework", "ecosystem": "composer"}))
    snyk = [u for u in refs.values() if "snyk" in u][0]
    assert "laravel%2Fframework" in snyk


def test_the_markdown_summary_carries_a_reference_link(run):
    _rc, out = run()
    md = (out / "findings" / "summary.md").read_text()
    assert "| Reference |" in md
    assert re.search(r"\| \[[^\]]+\]\(https://\S+\) \|", md), \
        "no reference link in the critical and high table"


# ---------------------------------------------------------------------------
# the printable edition
# ---------------------------------------------------------------------------

def test_the_printable_report_is_written(run):
    _rc, out = run()
    assert (out / "report-printable.html").is_file()
    assert (out / "report-printable.html").stat().st_size > 0


def test_the_printable_report_has_no_interactivity_at_all(run):
    """The whole point of the second edition. A filter that cannot be changed
    hides evidence, and a collapsed row prints as nothing."""
    _rc, out = run()
    html = (out / "report-printable.html").read_text().lower()
    for forbidden in ("<script", "<input", "<button", "<select", "<textarea",
                      "onclick", "<details", "<form"):
        assert forbidden not in html, f"the printable report contains {forbidden}"


def test_the_printable_report_hides_nothing_but_its_own_screen_banner(run):
    """One rule, one exception. The banner that says "this is the printable
    edition" is chrome and drops out on paper; no finding may do the same."""
    _rc, out = run()
    html = (out / "report-printable.html").read_text().lower()
    assert "visibility:hidden" not in html
    assert html.count("display:none") == 1
    assert ".screen-only{display:none!important}" in html


def test_the_printable_report_is_white_whatever_the_reader_prefers(run):
    """It is going onto paper. A dark-mode rendering would print as a black page."""
    _rc, out = run()
    html = (out / "report-printable.html").read_text()
    assert "prefers-color-scheme" not in html
    assert "color-scheme:light" in html
    assert "background:#fff" in html


def test_the_printable_report_paginates(run):
    _rc, out = run()
    html = (out / "report-printable.html").read_text()
    assert "@page" in html and "size:A4" in html
    assert "break-inside:avoid" in html, "a finding must not straddle a page break"
    assert "break-after:page" in html, "the cover is its own page"
    assert "display:table-header-group" in html, "table headers repeat across pages"


def test_the_printable_report_contains_every_finding(run):
    """No filter, no cap, no 'top 20' — it is the archival copy."""
    _rc, out = run()
    findings = _json(out / "findings" / "findings.json")["findings"]
    html = (out / "report-printable.html").read_text()
    for f in findings:
        assert html_escape(f["title"]) in html, f"missing from the printable report: {f['title']}"


def test_the_printable_report_numbers_its_findings(run):
    """A printed page has no anchors; a reference number is how it gets cited."""
    _rc, out = run()
    html = (out / "report-printable.html").read_text()
    counts = _json(out / "findings" / "summary.json")["by_severity"]
    for letter, severity in (("C", "critical"), ("H", "high"), ("M", "medium"),
                             ("L", "low"), ("I", "info")):
        if counts[severity]:
            assert f">{letter}-01<" in html


def test_the_printable_report_prints_its_link_addresses(run):
    """On paper a link is worth nothing without its address."""
    _rc, out = run()
    html = (out / "report-printable.html").read_text()
    assert "@media print" in html
    assert 'content:" · " attr(href)' in html


def test_the_printable_report_is_self_contained(run):
    _rc, out = run()
    html = (out / "report-printable.html").read_text()
    assert html.lstrip().startswith("<!doctype html>")
    for pattern in ("<link ", "<script src=", "@import", 'src="http', "src='http"):
        assert pattern not in html


def test_no_credential_reaches_the_printable_report(run):
    _rc, out = run()
    assert "AKIAIOSFODNN7EXAMPLE" not in (out / "report-printable.html").read_text()


def test_the_two_editions_report_the_same_findings(run):
    _rc, out = run()
    printable = (out / "report-printable.html").read_text()
    total = _json(out / "findings" / "summary.json")["total"]
    assert printable.count('<article class="f ') == total


# ---------------------------------------------------------------------------
# the interactive edition
# ---------------------------------------------------------------------------

def test_the_interactive_report_persists_nothing(run):
    """Sorting and filtering are for the session and the session only: a report
    that remembers a filter shows two readers two different sets of findings."""
    _rc, out = run()
    html = (out / "report.html").read_text()
    for api in ("localStorage", "sessionStorage", "document.cookie",
                "indexedDB", "history.pushState", "location.hash"):
        assert api not in html, f"the report persists state through {api}"


def test_the_two_editions_link_to_each_other(run):
    _rc, out = run()
    assert 'href="report-printable.html"' in (out / "report.html").read_text()
    assert 'href="report.html"' in (out / "report-printable.html").read_text()


def test_the_interactive_report_can_still_search_and_sort(run):
    _rc, out = run()
    html = (out / "report.html").read_text()
    assert 'type="search"' in html
    assert "th[data-k]" in html
    assert "sortDir" in html


def test_the_interactive_report_renders_the_references(run):
    _rc, out = run()
    html = (out / "report.html").read_text()
    assert "r.references" in html
    assert "cve.org" in html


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


def _single_source_tools(out):
    return {f["tools"][0] for f in _json(out / "findings" / "findings.json")["findings"]
            if f["corroboration"] < 2}


def test_a_per_tool_threshold_overrides_the_global_one_for_that_tool_only(run):
    _rc, out = run("--min-confidence", "0")
    present = _single_source_tools(out)
    assert present, "the fixtures need a single-source finding for this test"
    victim = sorted(present)[0]
    _rc, out = run("--min-confidence", "0", "--tool-min-confidence", f"{victim}=100")
    left = _single_source_tools(out)
    assert victim not in left
    assert present - {victim} <= left


def test_a_per_tool_zero_keeps_that_tools_findings_under_a_high_global(run):
    _rc, out = run("--min-confidence", "0")
    present = _single_source_tools(out)
    victim = sorted(present)[0]
    _rc, out = run("--min-confidence", "100", "--tool-min-confidence", f"{victim}=0")
    assert victim in _single_source_tools(out)


def test_malformed_per_tool_thresholds_are_ignored(ag):
    assert ag.parse_tool_min_confidence("semgrep=40, Hadolint=60 bogus x=y") == \
        {"semgrep": 40, "hadolint": 60}


def test_semgrep_severity_comes_from_the_rules_own_severity(ag, tmp_path):
    """SARIF folds critical and error into "error"; semgrep.json keeps them apart."""
    sarif = {"runs": [{"tool": {"driver": {"name": "Semgrep", "rules": [
        {"id": "r.crit", "defaultConfiguration": {"level": "error"}},
        {"id": "r.err", "defaultConfiguration": {"level": "error"}},
        {"id": "r.warn", "defaultConfiguration": {"level": "warning"}}]}},
        "results": [
            {"ruleId": rid, "message": {"text": "m"}, "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "src/A.java"}, "region": {"startLine": line}}}]}
            for rid, line in (("r.crit", 1), ("r.err", 2), ("r.warn", 3))]}]}
    (tmp_path / "semgrep.sarif").write_text(json.dumps(sarif))
    before, _runs, _seen = ag.load_all(str(tmp_path))
    assert [f["severity"] for f in before] == ["high", "high", "medium"]

    (tmp_path / "semgrep.json").write_text(json.dumps({"results": [
        {"check_id": "r.crit", "path": "/src/src/A.java", "start": {"line": 1},
         "extra": {"severity": "CRITICAL"}},
        {"check_id": "r.err", "path": "src/A.java", "start": {"line": 2},
         "extra": {"severity": "ERROR"}},
        {"check_id": "r.warn", "path": "src/A.java", "start": {"line": 3},
         "extra": {"severity": "INFO"}}]}))
    after, _runs, _seen = ag.load_all(str(tmp_path))
    assert [f["severity"] for f in after] == ["critical", "high", "low"]
