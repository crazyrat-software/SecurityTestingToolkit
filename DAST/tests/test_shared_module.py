# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""The aggregator is one module, shared with sastkit.

This is the file that lets the two toolkits merge later without reconciling two
report formats first, so the property worth guarding is that dastkit's copy is
still the whole thing — not a fork with the static half deleted because "we do
not need it here". If these fail, the copies have diverged.
"""
import pytest


def test_both_kits_are_declared(ag):
    assert set(ag.KITS) == {"sastkit", "dastkit"}
    for kit in ag.KITS.values():
        for key in ("title", "subject", "sarif_name", "unit", "caveat"):
            assert kit[key]


def test_both_halves_of_the_loader_are_present(ag):
    assert callable(ag.load_all), "the static loader was removed from this copy"
    assert callable(ag.load_all_dynamic), "the dynamic loader is missing"


@pytest.mark.parametrize("name", [
    "parse_sarif", "parse_trivy", "parse_grype", "parse_osv", "parse_trufflehog",
])
def test_the_static_parsers_are_still_here(ag, name):
    assert callable(getattr(ag, name))


@pytest.mark.parametrize("name", [
    "parse_nuclei", "parse_zap", "parse_nikto", "parse_whatweb", "parse_wafw00f",
    "parse_testssl", "parse_tlspqc", "parse_mailenum", "parse_swaks", "parse_checkdmarc",
    "parse_nmap", "parse_subfinder", "parse_theharvester", "parse_dnsrecon",
    "parse_dnsx", "parse_dnstwist", "parse_reverse",
])
def test_the_dynamic_parsers_are_all_here(ag, name):
    assert callable(getattr(ag.DynamicScan, name))


def test_every_category_has_a_label_and_a_guidance_entry(ag):
    for category in ag.STATIC_CATEGORIES + ag.DYNAMIC_CATEGORIES:
        assert category in ag.CATEGORY_LABEL, f"{category} has no name in the report"
        assert category in ag.CATEGORY_GUIDANCE, \
            f"{category} has no guidance fallback, not even an explicit empty one"


def test_no_guidance_url_is_generated_from_a_slug(ag):
    """A guessed documentation path 404s silently, and the container has no
    network to check it with."""
    urls = [u for _cwes, links in ag.GUIDANCE for _label, u in links]
    urls += [u for links in ag.CATEGORY_GUIDANCE.values() for _label, u in links]
    assert urls
    for url in urls:
        assert url.startswith("https://")
        assert "{" not in url and "}" not in url


def test_correlation_never_mixes_a_static_finding_with_a_dynamic_one(ag):
    """They describe different things and share no location vocabulary; merging
    them would produce a finding that points at two unrelated places."""
    findings = [
        ag.new_finding("semgrep", category="sast", severity="high",
                       title="SQL injection", cwe=["CWE-89"],
                       file="src/app.py", start_line=42),
        ag.new_finding("zap", category="web", severity="high",
                       title="SQL injection", cwe=["CWE-89"],
                       host="h.example.com", url="https://h.example.com/",
                       file="https://h.example.com/"),
    ]
    assert len(ag.correlate(findings)) == 2


def test_a_static_finding_still_carries_the_dynamic_fields_empty(ag):
    """Both kinds fill one schema, which is what lets the renderers not branch."""
    f = ag.new_finding("semgrep", category="sast", title="x")
    for key in ("host", "url", "evidence", "request", "response", "repro",
                "remediation", "cvss_vector", "cvss_score", "refs"):
        assert key in f


def test_dastkits_copy_is_byte_for_byte_sastkits():
    """One engine, two kits. A fix made to one copy and not the other is how the
    editions come to read differently for the same finding."""
    from pathlib import Path
    here = Path(__file__).resolve().parent.parent
    other = here.parent / "SAST" / "aggregator" / "aggregate.py"
    if not other.is_file():
        pytest.skip("sastkit is not checked out beside dastkit")
    assert (here / "report" / "aggregate.py").read_bytes() == other.read_bytes()
