# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""Severity, CWE and path normalisation.

CWE is the only vocabulary the seventeen tools share, and several of them do not
speak it. Everything here is upstream of correlation: get any of it wrong and
findings that describe one defect land in different buckets and never meet.
"""
import pytest


# ---------------------------------------------------------------------------
# severity
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    ("CRITICAL", "critical"), ("High", "high"), ("medium", "medium"),
    ("error", "high"), ("warning", "medium"), ("note", "low"), ("none", "info"),
    ("moderate", "medium"), ("important", "high"), ("negligible", "info"),
    ("blocker", "critical"), ("major", "high"), ("minor", "low"),
    ("informational", "info"), ("unknown", "info"),
    ("  HIGH  ", "high"),
])
def test_severity_vocabularies_converge(ag, raw, expected):
    """Each tool has its own severity words; they have to end up comparable."""
    assert ag.norm_sev(raw) == expected


def test_unrecognised_severity_falls_back(ag):
    assert ag.norm_sev(None) == "medium"
    assert ag.norm_sev("banana") == "medium"
    assert ag.norm_sev("banana", default="info") == "info"


@pytest.mark.parametrize("score,expected", [
    (10.0, "critical"), (9.0, "critical"), (8.9, "high"), (7.0, "high"),
    (6.9, "medium"), (4.0, "medium"), (3.9, "low"), (0.1, "low"), (0.0, "info"),
    ("6.1", "medium"),
])
def test_cvss_maps_to_the_cvss_bands(ag, score, expected):
    assert ag.sev_from_cvss(score) == expected


def test_cvss_of_nothing_is_not_a_severity(ag):
    """None means "no CVSS", which must not be mistaken for "info"."""
    assert ag.sev_from_cvss(None) is None
    assert ag.sev_from_cvss("not a number") is None


def test_worst_wins_when_feeds_disagree(ag):
    """Three advisory databases rate the same CVE differently. Take the worst."""
    assert ag.worst(["low", "critical", "medium"]) == "critical"
    assert ag.worst(["low", "info"]) == "low"
    assert ag.worst([]) == "info"
    assert ag.worst(["nonsense"]) == "info"


# ---------------------------------------------------------------------------
# CWE extraction
# ---------------------------------------------------------------------------

def test_cwe_is_found_in_every_shape_tools_write_it(ag):
    assert ag.extract_cwes("CWE-79") == ["CWE-79"]
    assert ag.extract_cwes("cwe_89") == ["CWE-89"]
    assert ag.extract_cwes("CWE 22") == ["CWE-22"]
    assert ag.extract_cwes("CWE-089") == ["CWE-89"], "leading zeros are normalised"
    assert ag.extract_cwes(["CWE-79: Cross-site Scripting"]) == ["CWE-79"]
    assert ag.extract_cwes({"tags": ["security", "CWE-798"]}) == ["CWE-798"]


def test_cwes_are_sorted_numerically_not_lexically(ag):
    assert ag.extract_cwes("CWE-89 CWE-798 CWE-22") == ["CWE-22", "CWE-89", "CWE-798"]


def test_cwe_from_sarif_taxonomy_relationships(ag):
    """gosec puts CWE in relationships rather than tags."""
    rule = {"relationships": [{"target": {"id": "78", "toolComponent": {"name": "CWE"}}}]}
    assert ag.cwes_from_relationships(rule) == {"CWE-78"}


def test_non_cwe_relationships_are_ignored(ag):
    rule = {"relationships": [{"target": {"id": "A03", "toolComponent": {"name": "OWASP"}}}]}
    assert ag.cwes_from_relationships(rule) == set()


# ---------------------------------------------------------------------------
# the Bandit table
# ---------------------------------------------------------------------------

def test_bandit_shell_tests_map_to_command_injection(ag):
    """Bandit emits no CWE at all. Without this table it agrees with nobody."""
    for test_id in ("B602", "B603", "B605", "B607"):
        assert ag.BANDIT_CWE[test_id] == 78


def test_bandit_table_is_well_formed(ag):
    """Every entry has to be a usable CWE number, or it silently does nothing."""
    for test_id, cwe in ag.BANDIT_CWE.items():
        assert test_id.startswith("B") and test_id[1:].isdigit(), test_id
        assert test_id.isupper(), f"{test_id} must be upper case - lookup uses rid.upper()"
        assert isinstance(cwe, int) and 0 < cwe < 1400, f"{test_id} -> {cwe}"


def test_bandit_table_covers_the_common_families(ag):
    assert ag.BANDIT_CWE["B608"] == 89, "hardcoded SQL"
    assert ag.BANDIT_CWE["B301"] == 502, "pickle"
    assert ag.BANDIT_CWE["B303"] == 327, "weak MD5"
    assert ag.BANDIT_CWE["B105"] == 259, "hardcoded password"
    assert ag.BANDIT_CWE["B501"] == 295, "certificate verification disabled"


# ---------------------------------------------------------------------------
# keyword inference
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    ("SQL Injection in user query", "CWE-89"),
    ("OS command injection", "CWE-78"),
    ("Cross-site scripting (XSS)", "CWE-79"),
    ("Path traversal via unchecked filename", "CWE-22"),
    ("Insecure deserialization with pickle", "CWE-502"),
    ("Usage of weak hashing library (MD5)", "CWE-327"),
    ("Certificate verification disabled", "CWE-295"),
    ("Hard-coded credential detected", "CWE-798"),
    ("Insecure random number generator", "CWE-330"),
    ("Server-side request forgery", "CWE-918"),
    ("Unprotected redirect to user input", "CWE-601"),
    ("XML external entity expansion", "CWE-611"),
    ("Cleartext transmission of credentials", "CWE-319"),
])
def test_a_cwe_is_inferred_from_a_descriptive_title(ag, text, expected):
    """Bearer and Brakeman describe the defect but never name a CWE."""
    assert ag.infer_cwe(text) == {expected}


def test_inference_declines_rather_than_guesses(ag):
    """A wrong CWE merges unrelated findings; no CWE only costs a duplicate row."""
    assert ag.infer_cwe("Pin versions in apt get install") == set()
    assert ag.infer_cwe("") == set()
    assert ag.infer_cwe(None) == set()


def test_more_specific_patterns_win(ag):
    """SQL injection must not be swallowed by the generic injection pattern."""
    assert ag.infer_cwe("SQL injection via string concatenation") == {"CWE-89"}
    assert ag.infer_cwe("Server-side template injection") == {"CWE-1336"}


# ---------------------------------------------------------------------------
# paths
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("given", [
    "file:///src/src/app.py",
    "/src/src/app.py",
    "src/app.py",
    "./src/app.py",
])
def test_every_form_a_tool_writes_reduces_to_one_path(ag, given):
    """Findings on one file must land in one bucket, or correlation never runs."""
    assert ag.relpath(given) == "src/app.py"


def test_a_repositorys_own_src_directory_survives(ag):
    """Stripping a bare leading `src/` was a real bug; the mount prefix is /src/."""
    assert ag.relpath("src/main.go") == "src/main.go"
    assert ag.relpath("/src/src/main.go") == "src/main.go"
    assert ag.relpath("/src/main.go") == "main.go"


def test_percent_encoding_is_undone(ag):
    assert ag.relpath("file:///src/my%20app/main.py") == "my app/main.py"


def test_the_mount_root_itself_is_the_repository(ag):
    assert ag.relpath("/src") == ""
    assert ag.relpath("") == ""
    assert ag.relpath(None) == ""


# ---------------------------------------------------------------------------
# titles
# ---------------------------------------------------------------------------

def test_semgrep_rule_ids_are_not_used_as_titles(ag):
    """"Semgrep Finding: python.lang..." makes two reports of one defect look
    unrelated to the title comparison in correlation."""
    title = ag.pick_title("Semgrep Finding: python.lang.security.audit.eval-detected",
                          "Detected the use of eval().", "python.lang...")
    assert title == "Detected the use of eval()."


def test_an_identifier_is_not_a_description(ag):
    assert ag.pick_title("subprocess_popen_with_shell_equals_true",
                         "subprocess call with shell=True identified.",
                         "B602") == "subprocess call with shell=True identified."


def test_a_real_short_description_is_preferred(ag):
    assert ag.pick_title("Audit use of command execution", "some message", "G204") \
        == "Audit use of command execution"


def test_the_rule_id_is_the_last_resort(ag):
    assert ag.pick_title("", "", "DL3008") == "DL3008"


def test_titles_are_one_line_and_bounded(ag):
    title = ag.pick_title("", "first line\nsecond line", "X")
    assert title == "first line"
    assert len(ag.pick_title("", "x" * 500, "X")) <= 220


# ---------------------------------------------------------------------------
# identifiers
# ---------------------------------------------------------------------------

def test_cve_and_ghsa_are_pulled_out_of_anything(ag):
    cves, ghsas = ag.extract_ids("CVE-2023-32681", ["GHSA-j8r2-6x86-q33q"])
    assert cves == ["CVE-2023-32681"]
    assert ghsas == ["GHSA-j8r2-6x86-q33q"]


def test_cve_case_is_normalised(ag):
    cves, _ = ag.extract_ids("cve-2023-32681")
    assert cves == ["CVE-2023-32681"]


def test_near_misses_are_not_identifiers(ag):
    cves, ghsas = ag.extract_ids("CVE-23-1", "GHSA-short")
    assert cves == [] and ghsas == []
