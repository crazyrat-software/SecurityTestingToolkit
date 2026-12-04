# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""findings/adversarial-risks.md: the findings grouped into risks, for editing and
for import by an agent with the Adversarial MCP server."""
import json
import re
from pathlib import Path

import pytest


@pytest.fixture
def run(ag, results_dir, monkeypatch):
    def _run(*extra):
        monkeypatch.setattr(
            "sys.argv", ["aggregate.py", "--results", str(results_dir), *extra])
        return ag.main(), results_dir
    return _run


def result(ag, **kw):
    """A merged finding, the shape write_risk_import works on."""
    base = ag.new_finding("semgrep", severity="high", title="t", description="d",
                          file="src/a.php", start_line=1)
    base.update(tools=["semgrep"], confidence=46, corroboration=1, rules=["semgrep:x"],
                severity_disagreement=[])
    base.update(kw)
    return base


def sca(ag, pkg, version="1.0.0", fix="2.0.0", sev="high", cwe=None, ghsa="GHSA-aaaa-bbbb-cccc"):
    return result(ag, category="sca", severity=sev, title=f"{pkg} {version} — {ghsa}",
                  description=f"{pkg} has a flaw", file="composer.lock", start_line=0,
                  package={"name": pkg, "version": version, "ecosystem": "composer", "fixed": fix},
                  fix=fix, ghsa=[ghsa], cwe=cwe or ["CWE-79"], tools=["trivy", "grype"],
                  rules=["trivy:" + ghsa], corroboration=2)


def blocks(text):
    """Every risk in the file: (yaml fields as a dict, description text)."""
    out = []
    for m in re.finditer(r"```yaml\n(.*?)\n```\n\n<!-- description:start -->\n(.*?)\n<!-- description:end -->",
                         text, re.S):
        fields, lines = {}, m.group(1).split("\n")
        i = 0
        while i < len(lines):
            line = lines[i]
            if line.startswith("threat_objectives:"):
                fields["threat_objectives"] = []
                i += 1
                while i < len(lines) and lines[i].startswith("  - "):
                    inner = lines[i][4:].strip("{}")
                    t, r = inner.split(", relevance: ")
                    fields["threat_objectives"].append(
                        (json.loads(t.split(": ", 1)[1]), json.loads(r)))
                    i += 1
                continue
            k, v = line.split(": ", 1)
            fields[k] = v if k == "import" else json.loads(v)
            i += 1
        out.append((fields, m.group(2)))
    return out


def summary_for(ag):
    return {"subject": "demo", "kit": "sastkit", "scan_started_at": "2026-11-09T11:40:40Z",
            "generated_at": "2026-11-25 10:00:00Z", "filter": {"severities": list(ag.SEVERITIES), "hidden": {}}}


def cfg(ag, **kw):
    c = {"prefix": "", "tags": [], "assignee": "", "status": "New", "exposure": "internet",
         "sast_tag": "SAST", "package_min": 3, "separate": []}
    c.update(kw)
    return c


def write(ag, tmp_path, results, **kw):
    path = tmp_path / "risks.md"
    ag.write_risk_import(str(path), summary_for(ag), results, cfg(ag, **kw))
    return path.read_text(), blocks(path.read_text())


# ---------------------------------------------------------------------------
# always written, no flag
# ---------------------------------------------------------------------------

def test_a_scan_writes_the_risk_file_without_being_asked(run):
    rc, out = run()
    assert rc == 0
    md = (out / "findings" / "adversarial-risks.md").read_text()
    assert "<!-- format: sastkit-adversarial-risks/1 -->" in md
    assert "## Instructions for the importer" in md
    assert blocks(md), "the fixture scan has findings, so there must be risks"


def test_every_risk_has_a_complete_block(run):
    _rc, out = run()
    for fields, desc in blocks((out / "findings" / "adversarial-risks.md").read_text()):
        for key in ("import", "adversarial_id", "title", "type", "source", "status",
                    "likelihood", "impact", "likelihood_reasoning", "impact_reasoning",
                    "tags", "threat_objectives", "initially_reported_urgency", "discovered_date"):
            assert key in fields, key
        assert fields["import"] == "yes" and fields["adversarial_id"] == ""
        assert fields["likelihood"] in ("Remote", "Unlikely", "Possible", "Probable", "Imminent")
        assert fields["impact"] in ("Very Low", "Low", "Medium", "High", "Severe")
        assert fields["type"] in ("Code", "Configuration", "Vulnerability")
        for head in ("**Details**", "**Scoring**", "**Remediation**", "**Findings**"):
            assert head in desc


def test_settings_reach_the_file(run):
    _rc, out = run("--risk-title-prefix", "Acme-Shop", "--risk-tags", "Acme PL,Q4",
                   "--risk-assignee", "a@b.example", "--risk-status", "Remediation",
                   "--risk-exposure", "employees")
    md = (out / "findings" / "adversarial-risks.md").read_text()
    for fields, _ in blocks(md):
        assert fields["title"].startswith("Acme-Shop – ")
        assert fields["tags"][:2] == ["Acme PL", "Q4"]
        assert fields["assigned_to"] == "a@b.example"
        assert fields["status"] == "Remediation"
    assert "`employees`" in md


def test_the_title_prefix_defaults_to_the_repository(run):
    _rc, out = run()
    summary = json.loads((out / "findings" / "summary.json").read_text())
    for fields, _ in blocks((out / "findings" / "adversarial-risks.md").read_text()):
        assert fields["title"].startswith(summary["subject"] + " – ")


def test_a_bad_exposure_is_refused(run):
    with pytest.raises(SystemExit):
        run("--risk-exposure", "everywhere")


def test_the_severity_filter_applies_and_is_noted(run):
    _rc, out = run("--severities", "critical")
    md = (out / "findings" / "adversarial-risks.md").read_text()
    assert "below the reporting level" in md
    for _f, desc in blocks(md):
        assert "[High]" not in desc and "[Medium]" not in desc


def test_a_dynamic_scan_does_not_get_one(ag, results_dir, monkeypatch):
    manifest = results_dir / "raw" / "_manifest.json"
    doc = json.loads(manifest.read_text())
    doc["kit"] = "dastkit"
    manifest.write_text(json.dumps(doc))
    monkeypatch.setattr("sys.argv", ["aggregate.py", "--results", str(results_dir)])
    ag.main()
    assert not (results_dir / "findings" / "adversarial-risks.md").exists()


# ---------------------------------------------------------------------------
# grouping
# ---------------------------------------------------------------------------

def test_a_library_family_is_one_risk_and_small_ones_share_one(ag, tmp_path):
    rs = [sca(ag, "twig/twig", "3.10.3", "3.27.0", ghsa=f"GHSA-t{i}") for i in range(4)] + \
         [sca(ag, "symfony/yaml", "5.4.40", "5.4.54", ghsa="GHSA-y1"),
          sca(ag, "symfony/cache", "5.4.40", "5.4.52", ghsa="GHSA-c1"),
          sca(ag, "symfony/process", "5.4.40", "5.4.46", ghsa="GHSA-p1"),
          sca(ag, "guzzlehttp/guzzle", "7.8.2", "7.15.2"),
          sca(ag, "aws/aws-sdk-php", "3.1.0", "3.9.0")]
    _md, risks = write(ag, tmp_path, rs)
    titles = [f["title"] for f, _ in risks]
    assert len(risks) == 3, titles
    assert any(t.endswith("Vulnerable twig/twig 3.10.3") for t in titles)
    assert any(t.endswith("Vulnerable symfony/* components") for t in titles)
    other = [t for t in titles if "Other vulnerable third-party libraries" in t]
    assert other and "guzzlehttp/guzzle" in other[0]


def test_a_family_can_be_pinned_to_its_own_risk(ag, tmp_path):
    rs = [sca(ag, "firebase/php-jwt", "5.5.1", "6.0.0", ghsa="GHSA-j1"),
          sca(ag, "guzzlehttp/guzzle", "7.8.2", "7.15.2")]
    _md, risks = write(ag, tmp_path, rs, separate=["firebase"])
    assert len(risks) == 2
    _md, risks = write(ag, tmp_path, rs)
    assert len(risks) == 1


def test_a_semgrep_advisory_joins_the_family_it_names(ag, tmp_path):
    adv = result(ag, category="sast", severity="high", title="Advisory",
                 description="Affected versions of symfony/yaml and symfony/symfony are vulnerable "
                             "to Uncontrolled Recursion.",
                 file="composer.lock", start_line=9274, cwe=["CWE-674"],
                 rules=["semgrep:ssc-1234"])
    rs = [adv] + [sca(ag, "symfony/yaml", "5.4.40", "5.4.54", ghsa=f"GHSA-y{i}") for i in range(2)]
    _md, risks = write(ag, tmp_path, rs)
    assert len(risks) == 1
    assert "composer.lock:9274" in risks[0][1]


def test_the_upgrade_target_stays_on_the_version_line_in_use(ag):
    assert ag._upgrade_target("v5.4.40", ["5.2.0, 5.4.54, 6.4.48, 7.4.21, 8.1.9"]) == "5.4.54"
    assert ag._upgrade_target("3.10.3", ["3.0.0, 3.27.0, 2.0.0"]) == "3.27.0"
    assert ag._upgrade_target("1.0.0", []) == ""


def test_secrets_are_one_risk_and_licences_are_not_risks(ag, tmp_path):
    rs = [result(ag, category="secrets", title="Secret: URI", file=".git/config", start_line=8,
                 tools=["trufflehog"], rules=["trufflehog:URI"]),
          result(ag, title="Generic Secret detected", file="docker-compose.yml", start_line=3,
                 cwe=["CWE-798"], rules=["semgrep:generic.secrets.security.detected-generic-secret"]),
          result(ag, category="license", severity="high", title="Licence GPL-2.0-only in mpdf/mpdf",
                 file="composer.lock")]
    md, risks = write(ag, tmp_path, rs)
    assert len(risks) == 1
    fields, desc = risks[0]
    assert fields["title"].startswith("demo – Hardcoded secrets in repository")
    assert "Credential Access - T1552.001: Credentials in Files" in fields["tags"]
    assert "NOT reproduced" in desc
    assert "mpdf" not in md.split("<!-- description:start -->", 1)[1]


def test_code_findings_group_by_weakness_class(ag, tmp_path):
    rs = [result(ag, title="concat", cwe=["CWE-89"], file="src/R.php", start_line=n,
                 rules=["semgrep:doctrine-dbal-dangerous-query"]) for n in (10, 20)] + \
         [result(ag, title="unlink", cwe=["CWE-22"], file="src/C.php", start_line=5,
                 rules=["semgrep:unlink-use"]),
          result(ag, title="md5", cwe=["CWE-697"], file="src/Auth.php", start_line=47,
                 rules=["semgrep:php.lang.security.md5-loose-equality.md5-loose-equality"])]
    _md, risks = write(ag, tmp_path, rs)
    titles = sorted(f["title"].split(" – ", 1)[1] for f, _ in risks)
    assert titles == ["Path traversal and unsafe file operations",
                      "SQL injection risk: queries built by string concatenation",
                      "Weak cryptography or hashing"]
    by = {f["title"].split(" – ", 1)[1]: f for f, _ in risks}
    assert "Initial Access - T1190: Exploit Public-Facing Application" in \
        by["SQL injection risk: queries built by string concatenation"]["tags"]
    assert "Credential Access - T1110.002: Brute Force: Password Cracking" in \
        by["Weak cryptography or hashing"]["tags"]
    assert "SAST" in by["Weak cryptography or hashing"]["tags"]


def test_docker_files_are_one_infrastructure_risk(ag, tmp_path):
    rs = [result(ag, category="iac", title="Image user should not be 'root'", file="Dockerfile",
                 rules=["trivy:DS-0002"], tools=["trivy"]),
          result(ag, category="iac", severity="critical",
                 title="Secrets passed via `build-args` or envs", file="Dockerfile", start_line=10,
                 rules=["trivy:DS-0031"], tools=["trivy"])]
    _md, risks = write(ag, tmp_path, rs)
    assert len(risks) == 1
    fields, _ = risks[0]
    assert fields["type"] == "Configuration"
    assert fields["initially_reported_urgency"] == "Critical"
    assert "Privilege Escalation - T1611: Escape to Host" in fields["tags"]
    assert "Credential Access - T1552.001: Credentials in Files" in fields["tags"]


# ---------------------------------------------------------------------------
# scoring and description
# ---------------------------------------------------------------------------

def test_exposure_drives_the_proposed_likelihood(ag, tmp_path):
    rs = [sca(ag, "twig/twig", ghsa=f"GHSA-{i}") for i in range(3)]
    assert write(ag, tmp_path, rs, exposure="internet")[1][0][0]["likelihood"] == "Possible"
    assert write(ag, tmp_path, rs, exposure="customers")[1][0][0]["likelihood"] == "Possible"
    assert write(ag, tmp_path, rs, exposure="employees")[1][0][0]["likelihood"] == "Unlikely"
    assert write(ag, tmp_path, rs, exposure="isolated")[1][0][0]["likelihood"] == "Remote"


def test_high_impact_weakness_classes_raise_the_impact(ag, tmp_path):
    inj = [sca(ag, "x/y", cwe=["CWE-94"], ghsa=f"GHSA-{i}") for i in range(3)]
    dos = [sca(ag, "x/y", cwe=["CWE-400"], ghsa=f"GHSA-{i}") for i in range(3)]
    assert write(ag, tmp_path, inj)[1][0][0]["impact"] == "High"
    assert write(ag, tmp_path, dos)[1][0][0]["impact"] == "Medium"


def test_the_description_is_formatted_and_complete(ag, tmp_path):
    rs = [sca(ag, "firebase/php-jwt", "v5.5.1", "6.0.0", sev="critical", cwe=["CWE-843"],
              ghsa="GHSA-8xf4-w7qw-pjjw")]
    rs[0]["cve"] = ["CVE-2021-46743"]
    _md, risks = write(ag, tmp_path, rs, package_min=1)
    fields, desc = risks[0]
    assert "\n- Findings: 1 (1 critical)" in desc          # lists, one item per line
    assert "\n   - Package:" in desc                       # nested lists keep their indent
    assert "\n- Upgrade firebase/php-jwt 5.5.1 to 6.0.0 or later." in desc
    assert "1. **[Critical] firebase/php-jwt v5.5.1 — GHSA-8xf4-w7qw-pjjw**" in desc
    for needle in ("   - Location: `composer.lock`", "   - Package: firebase/php-jwt v5.5.1 (fixed in 6.0.0)",
                   "   - Advisories: CVE-2021-46743, GHSA-8xf4-w7qw-pjjw", "   - CWE: CWE-843",
                   "   - MITRE ATT&CK: Initial Access - T1190: Exploit Public-Facing Application",
                   "   - Detected by: trivy, grype"):
        assert needle in desc, needle
    assert "\n\n**Scoring**\n" in desc


def test_threat_objectives_add_fraud_only_for_credential_and_auth_risks(ag, tmp_path):
    auth = [sca(ag, "a/b", cwe=["CWE-287"], ghsa=f"GHSA-{i}") for i in range(3)]
    other = [sca(ag, "a/b", cwe=["CWE-79"], ghsa=f"GHSA-{i}") for i in range(3)]
    assert ("Fraud", "Moderate") in write(ag, tmp_path, auth)[1][0][0]["threat_objectives"]
    assert ("Fraud", "Moderate") not in write(ag, tmp_path, other)[1][0][0]["threat_objectives"]


def test_the_file_is_deterministic(ag, tmp_path):
    rs = [sca(ag, "twig/twig", ghsa=f"GHSA-{i}") for i in range(3)] + \
         [result(ag, title="concat", cwe=["CWE-89"])]
    a = write(ag, tmp_path, rs)[0]
    b = write(ag, tmp_path, list(reversed(rs)))[0]
    assert a == b


def test_no_findings_still_writes_a_valid_file(ag, tmp_path):
    md, risks = write(ag, tmp_path, [])
    assert risks == [] and "No findings to import" in md
