# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""Sensitive values are masked everywhere a report is written, and only partly shown."""
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "config" / "sensitive-data.toml"
JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
       "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
       "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
PESEL = "44051401458"          # valid checksum


@pytest.fixture
def masker(ag):
    return ag.Masker(ag.load_rules(str(RULES)), 2)


def test_mask_value_keeps_only_the_ends(ag):
    assert ag.mask_value(JWT, 2) == "ey[REDACTED]5c"
    assert ag.mask_value("0123456789abcdefghij", 2) == "01[REDACTED]ij"
    assert ag.mask_value("0123456789abcdefg", 2) == "0[REDACTED]g", "one per side below 20"
    assert ag.mask_value("short-pw", 2) == "[REDACTED]", "too short to show anything"
    assert ag.mask_value(JWT, 0) == "[REDACTED]"
    # however many are requested, at most 1/10 per side
    assert ag.mask_value("a" * 20 + "b" * 20, 50) == "aaaa[REDACTED]bbbb"


def test_jwt_is_partly_masked_in_text(masker):
    out = masker.mask_text(f'token: "{JWT}" end')
    assert JWT not in out and "eyJzdWIi" not in out
    assert "ey[REDACTED]5c" in out


def test_pesel_needs_a_valid_checksum(masker):
    assert PESEL not in masker.mask_text(f"pesel {PESEL}")
    assert "4[REDACTED]8" in masker.mask_text(f"pesel {PESEL}")
    assert masker.mask_text("id 44051401459") == "id 44051401459", "bad checksum: not a PESEL"
    assert masker.mask_text("12345678901234") == "12345678901234", "longer digit run"


def test_other_formats(masker):
    assert "5500000000000004" not in masker.mask_text("card 5500 0000 0000 0004"[:5] + "5500000000000004")
    assert "PL61109010140000071219812874" not in masker.mask_text("PL61109010140000071219812874")
    assert "123-45-6789" not in masker.mask_text("ssn 123-45-6789")
    assert "5260250995" not in masker.mask_text("NIP 5260250995")
    assert "postgres://app:" in masker.mask_text("postgres://app:SuperSecretPw1@db/x")
    assert "SuperSecretPw1" not in masker.mask_text("postgres://app:SuperSecretPw1@db/x")


def test_assignment_keeps_the_name(masker):
    out = masker.mask_text('db_password = "correct-horse-battery"')
    assert out.startswith('db_password = "') and "correct-horse-battery" not in out


def test_masking_is_idempotent(masker):
    once = masker.mask_line(f'x = "{JWT}"')
    assert masker.mask_line(once) == once


def test_headers(masker):
    out = masker.mask_text("Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789")
    assert "abcdefghijklmnop" not in out and "[REDACTED]" in out


def test_rules_file_is_validated(ag, tmp_path):
    bad = tmp_path / "r.toml"
    for body, msg in [('[[rule]]\nid="a"\npattern="("\n', "bad regular expression"),
                      ('[[rule]]\nid="a"\npattern="x"\nvalidator="nope"\n', "unknown validator"),
                      ('[[rule]]\nid="a"\npattern="x"\ngroup="v"\n', "no group"),
                      ('[[rule]]\nid="a"\n', "no pattern"),
                      ("not toml [", "cannot read")]:
        bad.write_text(body)
        with pytest.raises(ValueError, match=msg):
            ag.load_rules(str(bad))


def test_a_user_rule_and_disabled_rule(ag, tmp_path):
    f = tmp_path / "r.toml"
    f.write_text('[[rule]]\nid="id-card"\npattern=\'\\b[A-Z]{3}\\s?\\d{6}\\b\'\nreveal=0\n'
                 '[[rule]]\nid="off"\npattern="hello"\nenabled=false\n')
    m = ag.Masker(ag.load_rules(str(f)), 2)
    assert m.mask_text("dowod ABC 123456 hello") == "dowod [REDACTED] hello"


def test_pem_body_is_masked_in_snippets(ag, tmp_path):
    repo = tmp_path / "repo"; repo.mkdir()
    (repo / "k.pem").write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\nabcdEFGH5678\n"
                                "-----END RSA PRIVATE KEY-----\n")
    r = ag.new_finding("gitleaks", file="k.pem", start_line=1, end_line=1)
    r["category"] = "secrets"
    snip = ag.build_snippet(r, ag.SourceTree(str(repo)), 5, 20, True)
    text = "\n".join(t for _n, t, _h in snip["lines"])
    assert "MIIEow" not in text and "abcdEFGH" not in text and "BEGIN RSA PRIVATE KEY" in text


def test_code_lines_of_any_finding_are_checked_against_the_rules(ag, tmp_path, masker):
    ag.set_masker(masker)
    try:
        repo = tmp_path / "repo"; repo.mkdir()
        (repo / "a.py").write_text(f'x = 1\nowner = "{PESEL}"\ny = eval(z)\n')
        r = ag.new_finding("semgrep", file="a.py", start_line=3, end_line=3)
        snip = ag.build_snippet(r, ag.SourceTree(str(repo)), 2, 10, True)
        text = "\n".join(t for _n, t, _h in snip["lines"])
        assert PESEL not in text and "eval(z)" in text
    finally:
        ag.set_masker(ag.Masker())


def test_findings_are_sanitised_in_every_field(ag, masker):
    r = ag.new_finding("gitleaks", category="secrets", file="a.py", start_line=1, end_line=1,
                       title="Secret", description=f"found {JWT}",
                       snippet=f'token = "{JWT}"', evidence=[f"seen {PESEL}"])
    r["extra"] = {"note": f"pesel {PESEL}"}
    assert ag.sanitize_findings([r], masker) >= 4
    blob = json.dumps(r)
    assert JWT not in blob and PESEL not in blob and "eyJzdWIi" not in blob
    assert r["snippet"].startswith('token = "ey[REDACTED]')
    assert r["file"] == "a.py"


def test_merged_sarif_is_sanitised(ag, masker):
    runs = [{"tool": {"driver": {"name": "gitleaks"}}, "results": [{
        "message": {"text": f"leak {JWT}"},
        "locations": [{"physicalLocation": {"region": {
            "snippet": {"text": f'PASSWORD = "hunter2hunter2"'}}}}]}]}]
    out = ag.sanitize_sarif_runs(runs, masker)
    blob = json.dumps(out)
    assert JWT not in blob and "hunter2hunter2" not in blob
    assert "hunter2hunter2" in json.dumps(runs), "the input is not modified"


def _run(results_dir, *extra):
    return subprocess.run([sys.executable, str(ROOT / "aggregator" / "aggregate.py"),
                           "--results", str(results_dir), *extra],
                          capture_output=True, text=True)


def test_end_to_end_no_report_contains_the_secret(results_dir, tmp_path):
    repo = tmp_path / "repo"; (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text(f'JWT = "{JWT}"\nowner = "{PESEL}"\n')
    raw = results_dir / "raw"
    (raw / "gitleaks.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "gitleaks", "rules": [{"id": "jwt"}]}},
        "results": [{"ruleId": "jwt", "level": "error",
                     "message": {"text": f"jwt has detected secret {JWT}"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "src/app.py"},
                         "region": {"startLine": 1, "snippet": {"text": f'JWT = "{JWT}"'}}}}]}]}]}))
    p = _run(results_dir, "--source", str(repo), "--sensitive-rules", str(RULES))
    assert p.returncode in (0, 2), p.stderr
    texts = {f.name: f.read_text(errors="replace") for f in results_dir.rglob("*")
             if f.is_file() and "raw" not in f.relative_to(results_dir).parts}
    assert any("report-full.html" in n for n in texts) and any("findings.json" in n for n in texts)
    for name, text in texts.items():
        assert JWT not in text, name
        assert "SflKxwRJSMeKKF2QT4" not in text, name
        assert PESEL not in text, name
    assert "ey[REDACTED]5c" in texts["findings.json"]

    p = _run(results_dir, "--source", str(repo), "--sensitive-rules", str(RULES), "--no-redact")
    assert JWT in (results_dir / "report-full.html").read_text()


def test_a_broken_rules_file_stops_the_run(results_dir, tmp_path):
    bad = tmp_path / "bad.toml"; bad.write_text('[[rule]]\nid="x"\npattern="("\n')
    p = _run(results_dir, "--sensitive-rules", str(bad))
    assert p.returncode == 1 and "bad regular expression" in p.stderr
    assert not (results_dir / "report.html").exists()
