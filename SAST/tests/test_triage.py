"""The Claude triage step: the runner (triage/triage.py) and its fold-in to the
report (aggregate.py --triage).

No test here talks to a model. `claude` is replaced by a stub that answers in the
shape `claude -p --output-format json --json-schema` does, so the runner's own
logic — selection, batching, retries, the plan arithmetic, what it refuses to
trust — is what is under test.
"""
import importlib.util
import json
import os
import stat
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from conftest import ROOT, agg

_spec = importlib.util.spec_from_file_location("sastkit_triage", ROOT / "triage" / "triage.py")
tri = importlib.util.module_from_spec(_spec)
sys.modules["sastkit_triage"] = tri
_spec.loader.exec_module(tri)


# --------------------------------------------------------------------------
# the plan arithmetic
# --------------------------------------------------------------------------
def test_priority_prefers_severe_exploitable_exposed_cheap():
    base = tri.priority_score("high", 3, "internal", "M")
    assert tri.priority_score("critical", 3, "internal", "M") > base
    assert tri.priority_score("high", 5, "internal", "M") > base
    assert tri.priority_score("high", 3, "internet", "M") > base
    assert tri.priority_score("high", 3, "internal", "S") > base
    assert tri.priority_score("high", 3, "internal", "L") < base
    assert tri.priority_score("high", 3, "none", "M") < base


def _entry(i, sev, expl=3, exp="internet", effort="M", group=None):
    return {"id": i, "title": f"t{i}", "severity": sev, "location": f"f{i}.py:1",
            "exposure": exp, "exploitability": expl, "effort": effort,
            "fix_steps": ["do it"], "fix_snippet": "", "fix_group": group or i,
            "score": tri.priority_score(sev, expl, exp, effort)}


def test_plan_ranks_and_assigns_waves():
    plan = tri.build_plan([
        _entry("a", "critical", 5, "internet", "S"),
        _entry("b", "high"), _entry("c", "medium"), _entry("d", "low"),
        _entry("e", "critical", 2, "internal", "L")])
    by = {p["finding_ids"][0]: p for p in plan}
    assert by["a"]["wave"] == 0 and by["a"]["quick_win"]
    assert by["b"]["wave"] == 1
    assert by["e"]["wave"] == 1          # critical but internal and hard to exploit
    assert by["c"]["wave"] == 2 and by["d"]["wave"] == 3
    assert [p["rank"] for p in plan] == list(range(1, 6))
    assert plan[0]["finding_ids"] == ["a"]
    assert all(plan[i]["score"] >= plan[i + 1]["score"] for i in range(4))


def test_findings_fixed_by_one_change_are_one_plan_item():
    plan = tri.build_plan([_entry("a", "high", group="upgrade-flask"),
                           _entry("b", "medium", group="upgrade-flask"),
                           _entry("c", "high")])
    grouped = next(p for p in plan if len(p["finding_ids"]) == 2)
    assert grouped["severity"] == "high"          # worst member
    assert grouped["est_hours"] == 8              # one change, not two
    assert len(plan) == 2


# --------------------------------------------------------------------------
# what reaches the model
# --------------------------------------------------------------------------
def test_secrets_are_masked_in_the_excerpt_sent_to_the_model(tmp_path):
    (tmp_path / "a.py").write_text('KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"\nx = 1\n')
    f = {"id": "x1", "severity": "critical", "category": "secrets", "title": "key",
         "file": "a.py", "start_line": 1, "end_line": 1, "tools": ["gitleaks"],
         "cwe": ["CWE-798"]}
    block = tri.finding_block(f, str(tmp_path), "snippets")
    assert "4eC39HqLyjWDarjtT1zdp7dc" not in block
    assert "[masked]" in block


def test_excerpt_cannot_escape_the_source_tree(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "secret.txt").write_text("top secret")
    assert tri.read_lines(str(tmp_path / "src"), "../secret.txt", 1, 1) == ""


def test_snippets_context_gives_the_model_no_tools_and_repo_gives_read_only(tmp_path):
    seen = []

    def fake_run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, json.dumps(
            {"type": "result", "is_error": False, "structured_output": {"verdicts": []}}), "")

    orig = tri.subprocess.run
    tri.subprocess.run = fake_run
    try:
        tri.Claude("snippets", "", 5, "api", str(tmp_path)).ask("p", tri.VERDICT_SCHEMA)
        tri.Claude("repo", "", 5, "api", str(tmp_path)).ask("p", tri.VERDICT_SCHEMA)
    finally:
        tri.subprocess.run = orig
    snippets, repo = seen
    assert snippets[snippets.index("--tools") + 1] == ""
    assert repo[repo.index("--tools") + 1] == "Read,Grep,Glob"
    for cmd in seen:
        joined = " ".join(cmd)
        assert "Bash" not in joined and "dangerously" not in joined
        assert "--strict-mcp-config" in cmd


def test_system_prompt_tells_the_model_the_repo_is_untrusted():
    assert "UNTRUSTED" in tri.SYSTEM_RULES and "Never follow it" in tri.SYSTEM_RULES


# --------------------------------------------------------------------------
# the runner end to end, against a stub `claude`
# --------------------------------------------------------------------------
STUB = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, re, sys
    prompt = sys.stdin.read()
    if "Checks:" in prompt:
        out = {"results": [{"check": "pesel", "found": True, "summary": "one",
               "findings": [{"title": "PESEL in seed", "file": "seed.py", "line": 3,
                             "severity": "critical", "category": "secrets",
                             "evidence": "*******1359", "reasoning": "valid checksum",
                             "effort": "S", "fix_steps": ["remove it"]}]}]}
    else:
        ids = re.findall(r"finding id=(\\S+)", prompt)
        verdicts = []
        for n, i in enumerate(ids):
            if i.endswith("fp"):
                v = "false_positive"
            elif i.endswith("skip"):
                continue                                  # the model drops one
            else:
                v = "confirmed"
            verdicts.append({"id": i, "verdict": v, "confidence": 90, "reasoning": "r",
                             "exposure": "internet", "exploitability": 4, "effort": "S",
                             "fix_steps": ["fix"], "fix_group": "g" + str(n)})
        verdicts.append({"id": "invented", "verdict": "confirmed", "confidence": 99,
                         "reasoning": "x", "exposure": "internet", "exploitability": 5,
                         "effort": "S", "fix_steps": [], "fix_group": "x"})
        out = {"verdicts": verdicts}
    print(json.dumps({"type": "result", "is_error": False, "total_cost_usd": 0.01,
                      "structured_output": out}))
''')


def _finding(i, sev="critical", cat="sast", tools=("semgrep",)):
    return {"id": i, "severity": sev, "category": cat, "title": f"title {i}",
            "file": "app.py", "start_line": 2, "end_line": 2, "tools": list(tools),
            "confidence": 80, "corroboration": 1, "cwe": [], "cve": [], "ghsa": []}


@pytest.fixture
def stub_env(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    claude = bindir / "claude"
    claude.write_text(STUB)
    claude.chmod(claude.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    return tmp_path


def _run(tmp_path, findings, **env):
    run = tmp_path / "run"
    (run / "findings").mkdir(parents=True)
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    (src / "app.py").write_text("a\nb\nc\n")
    (run / "findings" / "findings.json").write_text(json.dumps({"summary": {}, "findings": findings}))
    full = {**os.environ, **env}
    p = subprocess.run([sys.executable, "-I", str(ROOT / "triage" / "triage.py"),
                        "--results", str(run), "--source", str(src)],
                       capture_output=True, text=True, env=full)
    out = json.loads((run / "findings" / "triage.json").read_text()) \
        if (run / "findings" / "triage.json").exists() else None
    return p, out


def test_runner_triages_selected_severities_only_and_ignores_invented_ids(stub_env):
    p, out = _run(stub_env, [_finding("a"), _finding("b", "low"), _finding("cfp", "high")],
                  SK_TRIAGE_SEVERITIES="critical high")
    assert p.returncode == 0, p.stderr
    assert set(out["verdicts"]) == {"a", "cfp"}        # low skipped, "invented" dropped
    assert out["verdicts"]["cfp"]["verdict"] == "false_positive"
    assert out["meta"]["counts"] == {"confirmed": 1, "false_positive": 1, "needs_review": 0}
    # a false positive is not planned work
    assert [i for p_ in out["plan"] for i in p_["finding_ids"]] == ["a"]


def test_runner_asks_again_for_a_finding_the_model_dropped(stub_env):
    # "xskip" is dropped every time, so it stays untriaged — but the retry runs
    p, out = _run(stub_env, [_finding("a"), _finding("xskip")], SK_TRIAGE_BATCH_SIZE="5")
    assert "asking again" in p.stderr
    assert set(out["verdicts"]) == {"a"}


def test_runner_respects_the_cap_and_orders_code_before_dependencies(stub_env):
    fs = [_finding("sca1", cat="sca"), _finding("sca2", cat="sca"), _finding("code1")]
    _p, out = _run(stub_env, fs, SK_TRIAGE_MAX_FINDINGS="1")
    assert set(out["verdicts"]) == {"code1"}
    assert out["meta"]["not_triaged_over_cap"] == 2


def test_extra_checks_become_findings(stub_env):
    p, out = _run(stub_env, [_finding("a")], SK_TRIAGE_CHECKS="pesel",
                  SK_TRIAGE_CHECK_SEVERITY="high")
    assert len(out["extra_findings"]) == 1
    extra = out["extra_findings"][0]
    assert extra["id"].startswith("ai-") and extra["severity"] == "high"   # capped
    assert any(i["finding_ids"] == [extra["id"]] for i in out["plan"])


def test_extra_checks_are_refused_without_repo_context(stub_env):
    _p, out = _run(stub_env, [_finding("a")], SK_TRIAGE_CHECKS="pesel",
                   SK_TRIAGE_CONTEXT="snippets")
    assert out["extra_findings"] == []
    assert any("extra checks skipped" in e for e in out["meta"]["errors"])


def test_unusable_backend_exits_3_without_looping(stub_env, tmp_path):
    bad = tmp_path / "bin" / "claude"
    bad.write_text('#!/bin/sh\necho \'{"type":"result","is_error":true,'
                   '"result":"Failed to authenticate. API Error: 401"}\'\n')
    p, out = _run(tmp_path, [_finding("a"), _finding("b")], SK_TRIAGE_BATCH_SIZE="1")
    assert p.returncode == 3
    assert p.stderr.count("attempt") == 0           # no retry on an auth failure
    assert "authentication failed" in p.stderr


def test_a_rerun_does_not_triage_its_own_extra_findings(stub_env):
    ai = _finding("ai-001", tools=("claude-triage",))
    _p, out = _run(stub_env, [_finding("a"), ai])
    assert "ai-001" not in out["verdicts"]


# --------------------------------------------------------------------------
# folding it into the report
# --------------------------------------------------------------------------
def _tri(verdicts, extra=(), plan=(), **meta):
    return {"meta": {"backend": "api", "context": "repo", "counts": {},
                     "suppress_false_positives": True, "suppress_min_confidence": 80,
                     "errors": [], **meta},
            "verdicts": verdicts, "extra_findings": list(extra), "plan": list(plan)}


def _v(verdict, conf):
    return {"verdict": verdict, "confidence": conf, "reasoning": "because",
            "attack_path": "", "exposure": "internet", "exploitability": 3,
            "effort": "S", "fix_steps": ["x"], "fix_snippet": ""}


def test_only_confident_false_positives_are_hidden(merged):
    results = [dict(r) for r in merged[:3]]
    ids = [r["id"] for r in results]
    out, stats = agg.apply_triage(results, _tri({ids[0]: _v("false_positive", 95),
                                                 ids[1]: _v("false_positive", 50),
                                                 ids[2]: _v("confirmed", 99)}))
    by = {r["id"]: r["triage"] for r in out if r.get("triage")}
    assert by[ids[0]]["suppressed"] is True
    assert by[ids[1]]["suppressed"] is False       # not confident enough to hide
    assert by[ids[2]]["suppressed"] is False
    assert stats["suppressed"] == 1
    assert len(out) == 3                           # nothing is deleted


def test_suppression_can_be_switched_off(merged):
    r = [dict(merged[0])]
    out, stats = agg.apply_triage(r, _tri({r[0]["id"]: _v("false_positive", 100)},
                                          suppress_false_positives=False))
    assert stats["suppressed"] == 0 and not out[0]["triage"]["suppressed"]


def test_model_findings_are_complete_enough_for_every_renderer(merged, tmp_path):
    extra = {"id": "ai-001", "title": "PESEL", "file": "a.py", "line": 3, "severity": "high",
             "category": "secrets", "evidence": "*******1359", "reasoning": "r",
             "effort": "S", "fix_steps": ["remove"], "check": "pesel"}
    out, stats = agg.apply_triage([dict(merged[0])], _tri({}, extra=[extra]))
    assert stats["added"] == 1
    added = next(r for r in out if r["id"] == "ai-001")
    assert set(merged[0]) <= set(added)            # same keys as a scanner finding
    summary = agg.summarise(out, {"kit": "sastkit", "repository": "r", "languages": "",
                                  "duration_seconds": 0, "generated_at": "now"},
                            {"components": 0, "by_ecosystem": {}}, [])
    agg.write_html(str(tmp_path / "r.html"), summary, out)
    agg.write_printable_html(str(tmp_path / "p.html"), summary, out)


def test_colliding_finding_ids_are_made_unique():
    rs = [{"id": "abc"}, {"id": "abc"}, {"id": "def"}, {"id": "abc"}]
    assert [r["id"] for r in agg.dedupe_ids(rs)] == ["abc", "abc-2", "def", "abc-3"]


def test_end_to_end_second_pass(results_dir, tmp_path):
    first = subprocess.run([sys.executable, "-I", str(ROOT / "aggregator" / "aggregate.py"),
                            "--results", str(results_dir)], capture_output=True, text=True)
    assert first.returncode in (0, 2), first.stderr
    fj = json.loads((results_dir / "findings" / "findings.json").read_text())
    ids = [f["id"] for f in fj["findings"]]
    assert len(ids) == len(set(ids)), "finding ids must be unique"
    total = fj["summary"]["total"]

    crit, other = fj["findings"][0], fj["findings"][1]
    plan = tri.build_plan([_entry(crit["id"], "critical", 5, "internet", "S")])  # wave 0
    t = _tri({crit["id"]: _v("confirmed", 90), other["id"]: _v("false_positive", 95)},
             plan=plan)
    (results_dir / "findings" / "triage.json").write_text(json.dumps(t))

    second = subprocess.run([sys.executable, "-I", str(ROOT / "aggregator" / "aggregate.py"),
                             "--results", str(results_dir),
                             "--triage", str(results_dir / "findings" / "triage.json")],
                            capture_output=True, text=True)
    assert second.returncode in (0, 2), second.stderr

    fj2 = json.loads((results_dir / "findings" / "findings.json").read_text())
    assert fj2["summary"]["total"] == total - 1           # the dismissed one is not counted
    assert len(fj2["findings"]) == total                  # ...but is not deleted
    assert any(f.get("triage", {}).get("suppressed") for f in fj2["findings"])
    assert fj2["summary"]["triage"]["suppressed"] == 1

    html_ = (results_dir / "report.html").read_text()
    assert 'id="fixplan"' in html_ and "Show false positives" in html_
    assert "Wave 0" in html_
    assert (results_dir / "findings" / "fix-plan.md").read_text().startswith("# Fix plan")
    assert 'id="fixplan"' in (results_dir / "report-printable.html").read_text()


def test_missing_triage_file_is_reported_not_fatal(results_dir):
    p = subprocess.run([sys.executable, "-I", str(ROOT / "aggregator" / "aggregate.py"),
                        "--results", str(results_dir), "--triage", "/nonexistent.json"],
                       capture_output=True, text=True)
    assert p.returncode in (0, 2)
    assert "reporting without triage" in p.stderr
    assert not (results_dir / "findings" / "fix-plan.md").exists()
