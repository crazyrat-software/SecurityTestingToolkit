# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""Correlation and scoring.

The claim this toolkit makes is not "seventeen scanners" — it is that agreement
between independent scanners is a usable signal. That claim lives entirely in
`correlate`, `score` and `merge_cluster`. These tests hold it up.

The stated bias throughout is conservative: merging two distinct defects hides
work, whereas failing to merge two reports of one defect only costs a duplicate
row. So there are as many tests here for what must *not* merge as for what must.
"""
import pytest

from conftest import finding


def clusters_of(ag, findings):
    return ag.correlate(findings)


def cluster_containing(ag, findings, tool):
    for c in ag.correlate(findings):
        if any(f["tool"] == tool for f in c):
            return c
    raise AssertionError(f"no cluster contains a finding from {tool}")


# ---------------------------------------------------------------------------
# CWE families
# ---------------------------------------------------------------------------

def test_injection_cwes_share_one_family_key(ag):
    """Semgrep says CWE-94 where gosec says CWE-78 for the same line. Both are
    defensible; comparing raw ids would throw the agreement away."""
    assert ag.cwe_family_keys({"CWE-94"}) & ag.cwe_family_keys({"CWE-78"})


@pytest.mark.parametrize("a,b", [
    ("CWE-79", "CWE-80"),     # XSS / output encoding
    ("CWE-22", "CWE-23"),     # path traversal
    ("CWE-89", "CWE-564"),    # SQL injection
    ("CWE-327", "CWE-328"),   # weak crypto
    ("CWE-295", "CWE-297"),   # certificate validation
    ("CWE-502", "CWE-915"),   # deserialisation
    ("CWE-798", "CWE-259"),   # credential exposure
])
def test_neighbouring_cwes_are_equivalent(ag, a, b):
    assert ag.cwe_family_keys({a}) & ag.cwe_family_keys({b})


@pytest.mark.parametrize("a,b", [
    ("CWE-89", "CWE-79"),     # SQL injection is not XSS
    ("CWE-22", "CWE-327"),    # traversal is not weak crypto
    ("CWE-798", "CWE-918"),   # a hardcoded secret is not an SSRF
])
def test_unrelated_cwes_stay_apart(ag, a, b):
    assert not (ag.cwe_family_keys({a}) & ag.cwe_family_keys({b}))


def test_families_do_not_overlap(ag):
    """A CWE in two families would make both collapse into one another."""
    seen = {}
    for idx, family in enumerate(ag.CWE_FAMILIES):
        for cwe in family:
            assert cwe not in seen, f"CWE-{cwe} is in families {seen[cwe]} and {idx}"
            seen[cwe] = idx


def test_a_cwe_in_no_family_keeps_its_own_identity(ag):
    assert ag.cwe_family_keys({"CWE-1004"}) == {"cwe1004"}
    assert not (ag.cwe_family_keys({"CWE-1004"}) & ag.cwe_family_keys({"CWE-1005"}))


def test_a_malformed_cwe_does_not_crash_correlation(ag):
    assert ag.cwe_family_keys({"CWE-", "not-a-cwe", ""}) == {"CWE-", "not-a-cwe", ""}


# ---------------------------------------------------------------------------
# code findings
# ---------------------------------------------------------------------------

def test_two_tools_on_one_line_with_family_cwes_merge(ag):
    fs = [
        finding(ag, "semgrep", file="src/app.py", start_line=42, cwe=["CWE-94"],
                title="Detected subprocess with user input", severity="high"),
        finding(ag, "gosec", file="src/app.py", start_line=42, cwe=["CWE-78"],
                title="Subprocess launched with tainted input", severity="high"),
    ]
    assert len(clusters_of(ag, fs)) == 1


def test_psalm_taint_corroborates_semgrep_on_the_same_sink(ag):
    """The reason the CWE tables exist: neither Psalm nor PMD nor ShellCheck states
    a CWE, so without one they could never agree with anybody."""
    psalm = ag.parse_sarif({"runs": [{"tool": {"driver": {"name": "Psalm", "rules": [
        {"id": "244", "name": "TaintedSql", "properties": {"tags": ["security"]}}]}},
        "results": [{"ruleId": "244", "level": "error",
                     "message": {"text": "Detected tainted SQL"},
                     "locations": [{"physicalLocation": {
                         "artifactLocation": {"uri": "file:///src/src/index.php"},
                         "region": {"startLine": 6}}}]}]}]}, "psalm")
    fs = psalm + [finding(ag, "semgrep", file="src/index.php", start_line=6,
                          cwe=["CWE-89"], title="Tainted SQL string", severity="high")]
    clusters = clusters_of(ag, fs)
    assert len(clusters) == 1
    assert {f["tool"] for f in clusters[0]} == {"psalm", "semgrep"}


def test_shellcheck_unquoted_expansion_corroborates_a_shell_injection_finding(ag):
    sc = ag.parse_shellcheck({"comments": [{"file": "/src/deploy.sh", "line": 7,
                                            "level": "warning", "code": 2046,
                                            "message": "Quote this."}]})
    fs = sc + [finding(ag, "semgrep", file="deploy.sh", start_line=7, cwe=["CWE-78"],
                       title="Command injection", severity="high")]
    assert len(clusters_of(ag, fs)) == 1


def test_a_two_line_drift_still_merges(ag):
    """Tools disagree by a line or two about where a statement starts."""
    fs = [
        finding(ag, "semgrep", file="src/app.py", start_line=42, cwe=["CWE-94"], title="x"),
        finding(ag, "gosec", file="src/app.py", start_line=44, cwe=["CWE-78"], title="y"),
    ]
    assert len(clusters_of(ag, fs)) == 1


def test_a_three_line_drift_does_not(ag):
    fs = [
        finding(ag, "semgrep", file="src/app.py", start_line=42, cwe=["CWE-94"], title="x"),
        finding(ag, "gosec", file="src/app.py", start_line=45, cwe=["CWE-78"], title="y"),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_different_defect_classes_on_one_line_stay_separate(ag):
    """Two genuinely different bugs can share a line. Merging them hides one."""
    fs = [
        finding(ag, "semgrep", file="src/app.py", start_line=42, cwe=["CWE-89"], title="SQLi"),
        finding(ag, "bandit", file="src/app.py", start_line=42, cwe=["CWE-327"], title="Weak hash"),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_the_same_defect_in_different_files_stays_separate(ag):
    fs = [
        finding(ag, "semgrep", file="src/a.py", start_line=42, cwe=["CWE-89"], title="SQLi"),
        finding(ag, "bandit", file="src/b.py", start_line=42, cwe=["CWE-89"], title="SQLi"),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_sast_and_iac_do_not_merge_across_categories(ag):
    fs = [
        finding(ag, "checkov", category="iac", file="Dockerfile", start_line=5,
                cwe=["CWE-250"], title="Root user"),
        finding(ag, "semgrep", category="sast", file="Dockerfile", start_line=5,
                cwe=["CWE-250"], title="Root user"),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_findings_with_no_file_are_never_merged_by_location(ag):
    fs = [
        finding(ag, "semgrep", file="", start_line=0, cwe=["CWE-89"], title="SQLi"),
        finding(ag, "bandit", file="", start_line=0, cwe=["CWE-89"], title="SQLi"),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_two_untyped_findings_merge_on_a_similar_title(ag):
    """Neither tool supplied a CWE and inference declined: titles are all there is."""
    fs = [
        finding(ag, "bearer", file="src/app.py", start_line=10, cwe=[],
                title="Usage of weak hashing library MD5"),
        finding(ag, "brakeman", file="src/app.py", start_line=10, cwe=[],
                title="Weak hashing library MD5 usage"),
    ]
    assert len(clusters_of(ag, fs)) == 1


def test_two_untyped_findings_with_unlike_titles_do_not(ag):
    fs = [
        finding(ag, "bearer", file="src/app.py", start_line=10, cwe=[],
                title="Usage of weak hashing library MD5"),
        finding(ag, "brakeman", file="src/app.py", start_line=10, cwe=[],
                title="Dynamic render path allows local file inclusion"),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_a_one_sided_cwe_needs_a_much_closer_title(ag):
    """When only one side has a CWE the title bar rises from 0.62 to 0.78."""
    close = [
        finding(ag, "semgrep", file="src/app.py", start_line=5, cwe=["CWE-89"],
                title="SQL injection via string concatenation"),
        finding(ag, "bearer", file="src/app.py", start_line=5, cwe=[],
                title="SQL injection via string concatenation"),
    ]
    assert len(clusters_of(ag, close)) == 1

    loose = [
        finding(ag, "semgrep", file="src/app.py", start_line=5, cwe=["CWE-89"],
                title="SQL injection via string concatenation"),
        finding(ag, "bearer", file="src/app.py", start_line=5, cwe=[],
                title="Unsanitised database query built from request data"),
    ]
    assert len(clusters_of(ag, loose)) == 2


# ---------------------------------------------------------------------------
# dependency findings
# ---------------------------------------------------------------------------

def _dep(ag, tool, name="requests", version="2.19.1", **kw):
    return finding(ag, tool, category="sca",
                   package={"name": name, "version": version, "ecosystem": "pypi"},
                   file="requirements.txt", **kw)


def test_three_feeds_on_one_advisory_become_one_finding(ag):
    fs = [
        _dep(ag, "trivy", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"], severity="medium"),
        _dep(ag, "grype", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"], severity="medium"),
        _dep(ag, "osv", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"], severity="medium"),
    ]
    assert len(clusters_of(ag, fs)) == 1


def test_a_ghsa_and_its_cve_are_one_advisory(ag):
    """OSV usually names an advisory by GHSA while Trivy names it by CVE."""
    fs = [
        _dep(ag, "trivy", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
        _dep(ag, "osv", rule_id="GHSA-j8r2-6x86-q33q",
             cve=["CVE-2023-32681"], ghsa=["GHSA-j8r2-6x86-q33q"]),
    ]
    assert len(clusters_of(ag, fs)) == 1


def test_the_same_advisory_on_a_different_version_is_a_different_finding(ag):
    """Two versions of one package are two separate upgrades to make."""
    fs = [
        _dep(ag, "trivy", version="2.19.1", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
        _dep(ag, "grype", version="2.25.0", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_the_same_advisory_on_a_different_package_is_a_different_finding(ag):
    fs = [
        _dep(ag, "trivy", name="requests", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
        _dep(ag, "grype", name="urllib3", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_two_advisories_on_one_package_stay_separate(ag):
    fs = [
        _dep(ag, "trivy", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
        _dep(ag, "trivy", rule_id="CVE-2018-18074", cve=["CVE-2018-18074"]),
    ]
    assert len(clusters_of(ag, fs)) == 2


def test_package_names_match_case_insensitively(ag):
    fs = [
        _dep(ag, "trivy", name="Requests", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
        _dep(ag, "grype", name="requests", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
    ]
    assert len(clusters_of(ag, fs)) == 1


# ---------------------------------------------------------------------------
# secrets
# ---------------------------------------------------------------------------

def test_two_secret_scanners_at_one_location_agree(ag):
    """Gitleaks reports a location; TruffleHog reports a location and a digest."""
    fs = [
        finding(ag, "gitleaks", category="secrets", file="src/app.py", start_line=7,
                title="aws-access-token"),
        finding(ag, "trufflehog", category="secrets", file="src/app.py", start_line=7,
                title="Secret: AWS", extra={"secret_digest": "abc123"}),
    ]
    assert len(clusters_of(ag, fs)) == 1


def test_one_secret_in_two_files_is_one_finding(ag):
    """The same credential copied around is one rotation, not two."""
    fs = [
        finding(ag, "trufflehog", category="secrets", file="src/app.py", start_line=7,
                extra={"secret_digest": "abc123"}),
        finding(ag, "trufflehog", category="secrets", file="src/other.py", start_line=99,
                extra={"secret_digest": "abc123"}),
    ]
    assert len(clusters_of(ag, fs)) == 1


def test_different_secrets_at_different_places_stay_separate(ag):
    fs = [
        finding(ag, "trufflehog", category="secrets", file="src/app.py", start_line=7,
                extra={"secret_digest": "abc123"}),
        finding(ag, "trufflehog", category="secrets", file="src/app.py", start_line=40,
                extra={"secret_digest": "def456"}),
    ]
    assert len(clusters_of(ag, fs)) == 2


# ---------------------------------------------------------------------------
# scoring
# ---------------------------------------------------------------------------

def test_a_second_tool_raises_confidence(ag):
    one = [finding(ag, "semgrep", severity="high", cwe=["CWE-89"])]
    two = one + [finding(ag, "bandit", severity="high", cwe=["CWE-89"])]
    assert ag.score(two) > ag.score(one)


def test_the_corroboration_bonus_is_capped(ag):
    """Three agreeing tools is already conclusive; a fourth adds nothing."""
    three = [finding(ag, t, severity="high", cwe=["CWE-89"])
             for t in ("semgrep", "bandit", "bearer")]
    four = three + [finding(ag, "gosec", severity="high", cwe=["CWE-89"])]
    assert ag.score(four) == ag.score(three)


def test_severity_dominates_the_score(ag):
    crit = [finding(ag, "semgrep", severity="critical")]
    low = [finding(ag, "semgrep", severity="low")]
    assert ag.score(crit) > ag.score(low)


def test_a_lone_low_precision_low_severity_finding_is_penalised(ag):
    """The classic false positive, pushed down the queue rather than dropped."""
    lone = [finding(ag, "hadolint", severity="low")]
    corroborated = lone + [finding(ag, "checkov", severity="low")]
    assert ag.score(lone) < ag.score(corroborated) - 15


def test_the_penalty_does_not_apply_to_a_precise_tool(ag):
    assert ag.score([finding(ag, "osv", severity="low")]) \
        > ag.score([finding(ag, "hadolint", severity="low")])


def test_a_known_fix_raises_confidence(ag):
    assert ag.score([finding(ag, "trivy", severity="high", fix="2.31.0")]) \
        > ag.score([finding(ag, "trivy", severity="high")])


def test_a_live_verified_secret_scores_highest(ag):
    verified = [finding(ag, "trufflehog", severity="critical", extra={"verified": True})]
    unverified = [finding(ag, "trufflehog", severity="critical", extra={"verified": False})]
    assert ag.score(verified) > ag.score(unverified)


def test_an_attached_cve_raises_confidence(ag):
    assert ag.score([finding(ag, "trivy", severity="high", cve=["CVE-2023-32681"])]) \
        > ag.score([finding(ag, "trivy", severity="high")])


def test_scores_stay_inside_the_stated_range(ag):
    best = [finding(ag, t, severity="critical", fix="1.0", cve=["CVE-2023-32681"],
                    extra={"verified": True}) for t in ("osv", "trivy", "grype", "semgrep")]
    worst = [finding(ag, "hadolint", severity="info")]
    assert 0 <= ag.score(worst) <= ag.score(best) <= 100


def test_every_tool_has_a_declared_precision(ag):
    """A tool missing from the table silently scores as an average one."""
    for tool in ag.CATEGORY_OF_TOOL:
        assert tool in ag.TOOL_PRECISION, f"{tool} has no precision"


# ---------------------------------------------------------------------------
# merging
# ---------------------------------------------------------------------------

def test_a_merged_finding_credits_every_tool(ag):
    cluster = [finding(ag, "semgrep", severity="medium", file="src/app.py", start_line=42,
                       cwe=["CWE-94"], title="Command injection"),
               finding(ag, "gosec", severity="high", file="src/app.py", start_line=42,
                       cwe=["CWE-78"], title="Subprocess with tainted input")]
    m = ag.merge_cluster(cluster)
    assert sorted(m["tools"]) == ["gosec", "semgrep"]
    assert m["corroboration"] == 2


def test_a_merge_takes_the_worst_severity(ag):
    """A disagreement between feeds is resolved upward, never quietly downward."""
    m = ag.merge_cluster([finding(ag, "trivy", severity="medium"),
                          finding(ag, "grype", severity="critical")])
    assert m["severity"] == "critical"


def test_a_merge_keeps_every_tools_own_cwe(ag):
    m = ag.merge_cluster([finding(ag, "semgrep", cwe=["CWE-94"]),
                          finding(ag, "gosec", cwe=["CWE-78"])])
    assert set(m["cwe"]) == {"CWE-78", "CWE-94"}


def test_a_merge_prefers_a_real_source_file_over_a_generated_sbom(ag):
    """Locating a dependency inside the SBOM is correct and useless: the reader
    needs the manifest they can actually edit."""
    m = ag.merge_cluster([
        finding(ag, "grype", category="sca", file="raw/sbom.cdx.json",
                package={"name": "requests", "version": "2.19.1"}),
        finding(ag, "osv", category="sca", file="requirements.txt",
                package={"name": "requests", "version": "2.19.1"}),
    ])
    assert m["file"] == "requirements.txt"


def test_a_single_tool_finding_survives_correlation_intact(ag):
    m = ag.merge_cluster([finding(ag, "semgrep", severity="high", file="src/app.py",
                                  start_line=88, title="XSS", cwe=["CWE-79"])])
    assert m["corroboration"] == 1
    assert m["tools"] == ["semgrep"]
    assert m["title"] == "XSS"


def test_correlation_loses_nothing(ag):
    """Every input finding must end up in exactly one cluster."""
    fs = [
        finding(ag, "semgrep", file="src/app.py", start_line=42, cwe=["CWE-94"], title="a"),
        finding(ag, "gosec", file="src/app.py", start_line=42, cwe=["CWE-78"], title="b"),
        finding(ag, "bandit", file="src/other.py", start_line=1, cwe=["CWE-89"], title="c"),
        _dep(ag, "trivy", rule_id="CVE-2023-32681", cve=["CVE-2023-32681"]),
        finding(ag, "gitleaks", category="secrets", file="x.py", start_line=1, title="d"),
    ]
    clusters = clusters_of(ag, fs)
    assert sum(len(c) for c in clusters) == len(fs)


def test_correlating_nothing_is_not_an_error(ag):
    assert ag.correlate([]) == []
