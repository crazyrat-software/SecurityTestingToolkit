"""Scan timestamps, the severity filter and report-full.html."""
import json
import os
import shutil
from pathlib import Path

import pytest


@pytest.fixture
def repo(tmp_path):
    """A source tree whose layout matches the fixture findings' paths."""
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    lines = [f"line {i}" for i in range(1, 101)]
    (root / "src" / "app.py").write_text("\n".join(lines) + "\n")
    return root


@pytest.fixture
def run(ag, results_dir, monkeypatch):
    def _run(*extra):
        monkeypatch.setattr(
            "sys.argv", ["aggregate.py", "--results", str(results_dir), *extra])
        return ag.main(), results_dir
    return _run


def _findings(out):
    return json.loads((out / "findings" / "findings.json").read_text())


# ---------------------------------------------------------------------------
# timestamps
# ---------------------------------------------------------------------------

def test_the_scan_timestamp_reaches_every_artifact(run, results_dir):
    manifest = results_dir / "raw" / "_manifest.json"
    doc = json.loads(manifest.read_text())
    doc.update(timestamp="20261016T130349Z", started_at="2026-10-16T13:03:49Z",
               finished_at="2026-10-16T13:05:00Z")
    manifest.write_text(json.dumps(doc))
    _rc, out = run()

    summary = json.loads((out / "findings" / "summary.json").read_text())
    assert summary["scan_timestamp"] == "20261016T130349Z"
    assert summary["scan_started_at"] == "2026-10-16T13:03:49Z"
    assert _findings(out)["summary"]["scan_started_at"] == "2026-10-16T13:03:49Z"
    for name in ("report.html", "report-printable.html", "report-full.html", "findings/summary.md"):
        assert "2026-10-16T13:03:49Z" in (out / name).read_text(), name
    sarif = json.loads((out / "findings" / "sastkit.sarif").read_text())
    assert sarif["runs"][0]["invocations"][0]["startTimeUtc"] == "2026-10-16T13:03:49Z"


def test_an_old_manifest_without_a_timestamp_still_reports(run):
    rc, out = run()
    assert rc == 0
    assert "scan_started_at" in json.loads((out / "findings" / "summary.json").read_text())


# ---------------------------------------------------------------------------
# severity filter
# ---------------------------------------------------------------------------

def test_severities_parse(ag):
    assert ag.parse_severities("all") == set(ag.SEVERITIES)
    assert ag.parse_severities("") == set(ag.SEVERITIES)
    assert ag.parse_severities("Critical, high") == {"critical", "high"}
    assert ag.parse_severities("high medium") == {"high", "medium"}
    with pytest.raises(ValueError):
        ag.parse_severities("high,urgent")


def test_a_bad_severity_is_a_usage_error(run):
    with pytest.raises(SystemExit) as exc:
        run("--severities", "urgent")
    assert exc.value.code == 2


def test_only_the_chosen_severities_are_reported(run):
    _rc, everything = run()
    all_sevs = {f["severity"] for f in _findings(everything)["findings"]}
    assert len(all_sevs) > 1, "the fixtures need several severities for this test"

    keep = sorted(all_sevs)[0]
    _rc, out = run("--severities", keep)
    doc = _findings(out)
    assert {f["severity"] for f in doc["findings"]} == {keep}
    assert doc["summary"]["filter"]["severities"] == [keep]
    assert sum(doc["summary"]["filter"]["hidden"].values()) > 0
    assert doc["summary"]["total"] == len(doc["findings"])


def test_every_report_file_is_filtered_and_says_so(run, ag):
    _rc, out = run("--severities", "critical")
    sarif = json.loads((out / "findings" / "sastkit.sarif").read_text())
    assert all(r["level"] == "error" for r in sarif["runs"][0]["results"])
    for name in ("report.html", "report-printable.html", "report-full.html"):
        text = (out / name).read_text()
        assert "below the reporting level" in text, f"{name} does not mention the filter"
    assert "below the reporting level" in (out / "findings" / "summary.md").read_text()
    printable = (out / "report-printable.html").read_text()
    assert 'class="sev high"' not in printable.split('id="findings"')[1]


def test_no_filter_means_no_notice(run):
    _rc, out = run()
    assert "below the reporting level" not in (out / "report.html").read_text()
    assert _findings(out)["summary"]["filter"]["hidden"] == {}


def test_narrowing_a_report_never_relaxes_the_gate(run):
    """The gate is evaluated on every finding. A report limited to the mildest
    severity present must still fail a run that has a `high` finding."""
    _rc, everything = run()
    present = {f["severity"] for f in _findings(everything)["findings"]}
    assert "high" in present and len(present) > 1, "the fixtures need high and something milder"
    mildest = [s for s in ("info", "low", "medium") if s in present][0]

    rc_all, _ = run("--fail-on", "high")
    assert rc_all == 2
    rc_narrow, out = run("--fail-on", "high", "--severities", mildest)
    assert rc_narrow == 2
    assert {f["severity"] for f in _findings(out)["findings"]} == {mildest}


# ---------------------------------------------------------------------------
# report-full.html
# ---------------------------------------------------------------------------

def test_full_report_is_written_by_default(run):
    _rc, out = run()
    assert (out / "report-full.html").is_file()


def test_no_full_report_flag(run):
    _rc, out = run("--no-full-report")
    assert not (out / "report-full.html").exists()
    assert (out / "report-printable.html").is_file()


def test_full_report_quotes_the_flagged_code(run, repo):
    _rc, out = run("--source", str(repo))
    html = (out / "report-full.html").read_text()
    assert '<pre class="code">' in html
    assert '<span class="cl hit"><i>42</i>line 42</span>' in html, \
        "the flagged line is not highlighted"
    # context either side, at the default of four lines
    assert '<span class="cl"><i>38</i>line 38</span>' in html
    assert '<span class="cl"><i>46</i>line 46</span>' in html
    assert "<i>37</i>line 37" not in html


def test_context_and_cap_are_configurable(run, repo):
    _rc, out = run("--source", str(repo), "--context-lines", "1")
    html = (out / "report-full.html").read_text()
    assert "<i>41</i>line 41" in html and "<i>40</i>line 40" not in html


def test_printable_report_carries_no_code(run, repo):
    _rc, out = run("--source", str(repo))
    assert '<pre class="code">' not in (out / "report-printable.html").read_text()
    assert '<pre class="code">' not in (out / "report.html").read_text()


def test_full_report_has_no_script(run, repo):
    _rc, out = run("--source", str(repo))
    assert "<script" not in (out / "report-full.html").read_text()


def test_code_is_html_escaped(ag, repo):
    (repo / "src" / "x.html").write_text("<script>alert(1)</script>\n")
    tree = ag.SourceTree(str(repo))
    r = ag.new_finding("semgrep", file="src/x.html", start_line=1, end_line=1)
    r.update(category="sast", cwe=[])
    markup = ag.render_snippet(ag.build_snippet(r, tree, 0, 10, True))
    assert "<script>" not in markup and "&lt;script&gt;" in markup


def test_without_a_source_tree_the_tools_own_snippet_is_used(run):
    rc, out = run()   # no --source
    assert rc == 0
    html = (out / "report-full.html").read_text()
    assert "the source tree was not available" in html


def test_a_symlink_cannot_read_outside_the_repository(ag, repo, tmp_path):
    secret = tmp_path / "outside.txt"
    secret.write_text("TOP SECRET\n")
    os.symlink(secret, repo / "src" / "leak.py")
    tree = ag.SourceTree(str(repo))
    assert tree.lines("src/leak.py") is None
    assert tree.lines("../outside.txt") is None
    assert tree.lines("src/app.py") is not None


def test_binary_and_huge_files_are_not_quoted(ag, repo):
    (repo / "blob.bin").write_bytes(b"\0" * 100 + b"abc")
    (repo / "huge.txt").write_text("x\n" * 1_100_000)
    tree = ag.SourceTree(str(repo))
    assert tree.lines("blob.bin") is None
    assert tree.lines("huge.txt") is None


def test_secrets_are_masked_in_the_code(ag, repo):
    (repo / "src" / "cfg.py").write_text(
        'import os\nAWS_KEY = "AKIAIOSFODNN7EXAMPLE"\nDEBUG = True\n')
    tree = ag.SourceTree(str(repo))
    r = ag.new_finding("gitleaks", file="src/cfg.py", start_line=2, end_line=2)
    snip = ag.build_snippet(r, tree, 1, 10, True)
    text = "\n".join(t for _n, t, _h in snip["lines"])
    assert "AKIAIOSFODNN7EXAMPLE" not in text and "[REDACTED]" in text
    assert "AWS_KEY" in text and "DEBUG = True" in text, "only the value should go"
    assert "credential values masked" in snip["note"]

    unmasked = ag.build_snippet(r, tree, 1, 10, False)
    assert "AKIAIOSFODNN7EXAMPLE" in "\n".join(t for _n, t, _h in unmasked["lines"])


def test_a_secret_is_masked_under_an_unrelated_finding_too(ag, repo):
    """The Dockerfile that bakes a key in is also a misconfiguration finding; its
    context lines must not print what the secrets finding is about."""
    (repo / "Dockerfile").write_text(
        'FROM python:3.9\nENV API_TOKEN=xoxb-123456789012-AbCdEfGh\nUSER root\n')
    tree = ag.SourceTree(str(repo))
    secret = ag.new_finding("gitleaks", file="Dockerfile", start_line=2, end_line=2)
    secret["category"] = "secrets"
    lint = ag.new_finding("hadolint", file="Dockerfile", start_line=3, end_line=3)
    lint["category"] = "iac"
    lines = ag.secret_line_set([secret, lint])
    assert ("Dockerfile", 2) in lines and ("Dockerfile", 3) not in lines

    snip = ag.build_snippet(lint, tree, 2, 10, True, lines)
    text = "\n".join(t for _n, t, _h in snip["lines"])
    assert "xoxb-123456789012" not in text and "[REDACTED]" in text
    assert "USER root" in text


def test_a_dependency_finding_is_located_by_package_name(ag, repo):
    (repo / "requirements.txt").write_text("flask==1.0\nrequests==2.0\nurllib3==1.2\n")
    tree = ag.SourceTree(str(repo))
    r = ag.new_finding("trivy", file="requirements.txt",
                       package={"name": "requests", "version": "2.0"})
    snip = ag.build_snippet(r, tree, 0, 10, True)
    assert [(n, h) for n, _t, h in snip["lines"]] == [(2, True)]
    assert "located by package name" in snip["note"]


def test_a_long_range_is_cut_and_the_cut_is_marked(ag, repo):
    tree = ag.SourceTree(str(repo))
    r = ag.new_finding("semgrep", file="src/app.py", start_line=10, end_line=90)
    snip = ag.build_snippet(r, tree, 0, 5, True)
    assert len(snip["lines"]) == 5
    assert "first 5 lines" in snip["note"]


def test_a_finding_with_no_line_and_no_package_shows_no_code(ag, repo):
    tree = ag.SourceTree(str(repo))
    r = ag.new_finding("checkov", file="src/app.py")
    assert ag.build_snippet(r, tree, 3, 10, True) is None
