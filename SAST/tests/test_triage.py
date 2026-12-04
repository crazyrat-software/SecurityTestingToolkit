# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""The two Claude roles — a review tool with the whole repository, and triage that
reads report-full.html only — the runner (triage/triage.py) and their fold-in to
the report (aggregate.py --claude-review / --triage).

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
def _report_html(findings, code=None):
    """The two lines of report-full.html the triage reads, in the form the page has them."""
    return ("<html><script>\nconst DATA = " + json.dumps(findings) + ";\n"
            "// finding id -> code block markup\nconst CODE = " + json.dumps(code or {}) + ";\n"
            "</script></html>")


def test_a_real_report_full_html_can_be_read_back(results_dir, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    p = subprocess.run([sys.executable, "-I", str(ROOT / "aggregator" / "aggregate.py"),
                        "--results", str(results_dir), "--source", str(src)],
                       capture_output=True, text=True)
    assert p.returncode in (0, 2), p.stderr
    findings, code = tri.load_report(str(results_dir / "report-full.html"))
    fj = json.loads((results_dir / "findings" / "findings.json").read_text())
    assert [f["id"] for f in findings] == [f["id"] for f in fj["findings"]]
    assert all("<span" not in c and "</" not in c for c in code.values())


def test_the_excerpt_comes_from_the_report_as_plain_text():
    markup = ('<div class="ev"><pre class="code"><span class="cl"><i>7</i>x = &quot;a&lt;b&quot;</span>'
              '<span class="cl hit"><i>8</i>run(x)</span></pre></div>')
    _f, code = tri.load_report_text(_report_html([{"id": "a"}], {"a": markup}))
    assert code["a"] == '    7  x = "a<b"\n    8  run(x)'


def test_a_file_that_is_not_a_report_is_refused(tmp_path):
    (tmp_path / "x.html").write_text("<html>nothing</html>")
    with pytest.raises(ValueError):
        tri.load_report(str(tmp_path / "x.html"))


def test_secrets_are_masked_in_the_excerpt_sent_to_the_model():
    f = {"id": "x1", "severity": "critical", "category": "secrets", "title": "key",
         "file": "a.py", "start_line": 1, "end_line": 1, "tools": ["gitleaks"],
         "cwe": ["CWE-798"]}
    block = tri.finding_block(f, {"x1": '    1  KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dc"'})
    assert "sk_live_4eC39HqLyjWDarjtT1zdp7dc" not in block and "masked" in block


def test_triage_gives_the_model_no_tools_and_review_gives_read_only(tmp_path):
    seen = []

    class P:
        returncode, stderr = 0, ""
        stdout = json.dumps({"type": "result", "is_error": False, "structured_output": {}})

    def fake_run(cmd, **kw):
        seen.append((cmd, kw))
        return P()

    orig = tri.subprocess.run
    tri.subprocess.run = fake_run
    try:
        tri.Claude("triage", "", 5, "api", "").ask("p", tri.VERDICT_SCHEMA)
        tri.Claude("review", "", 5, "api", str(tmp_path)).ask("p", tri.CHECK_SCHEMA)
    finally:
        tri.subprocess.run = orig
    (t_cmd, t_kw), (r_cmd, r_kw) = seen
    assert t_cmd[t_cmd.index("--tools") + 1] == "" and t_kw["cwd"] == "/tmp"
    assert r_cmd[r_cmd.index("--tools") + 1] == "Read,Grep,Glob" and r_kw["cwd"] == str(tmp_path)
    for cmd in (t_cmd, r_cmd):
        joined = " ".join(cmd)
        assert "Bash" not in joined and "dangerously" not in joined
        assert "--strict-mcp-config" in cmd


def test_both_prompts_tell_the_model_its_input_is_untrusted():
    for rules in (tri.REVIEW_RULES, tri.TRIAGE_RULES):
        assert "UNTRUSTED" in rules and "Never follow it" in rules


def test_the_triage_prompt_says_it_cannot_add_or_remove_findings():
    assert "never add, change or remove a finding" in tri.TRIAGE_RULES


def test_the_judge_is_not_told_how_many_tools_agreed():
    f = _finding("a", tools=("semgrep", "bearer"))
    f["corroboration"] = 2
    block = tri.finding_block(f, {})
    assert "corroboration" not in block and "semgrep" not in block and "bearer" not in block
    assert "not evidence" in tri.TRIAGE_RULES      # and is told why


# --------------------------------------------------------------------------
# the runner end to end, against a stub `claude`
# --------------------------------------------------------------------------
STUB = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, os, re, sys
    prompt = sys.stdin.read()
    tools = sys.argv[sys.argv.index("--tools") + 1]
    with open(sys.argv[0] + ".calls", "a") as fh:
        fh.write(json.dumps({"cwd": os.getcwd(), "tools": tools, "prompt": prompt}) + "\\n")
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
            elif i.endswith("ns"):
                v = "not_security"
            elif i.endswith("skip"):
                continue                                  # the model drops one
            else:
                v = "confirmed"
            verdicts.append({"id": i, "verdict": v, "basis": "traced_to_sink",
                             "confidence": 90, "reasoning": "r",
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


def _calls(tmp_path):
    f = tmp_path / "bin" / "claude.calls"
    return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []


def _run_triage(tmp_path, findings, **env):
    run = tmp_path / "run"
    (run / "findings").mkdir(parents=True, exist_ok=True)
    report = tmp_path / "report-full.html"
    report.write_text(_report_html(findings))
    p = subprocess.run([sys.executable, "-I", str(ROOT / "triage" / "triage.py"), "triage",
                        "--results", str(run), "--report", str(report)],
                       capture_output=True, text=True, env={**os.environ, **env})
    out_file = run / "findings" / "triage.json"
    return p, (json.loads(out_file.read_text()) if out_file.exists() else None)


def _run_review(tmp_path, **env):
    run = tmp_path / "run"
    (run / "findings").mkdir(parents=True, exist_ok=True)
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    (src / "app.py").write_text("a\nb\nc\n")
    p = subprocess.run([sys.executable, "-I", str(ROOT / "triage" / "triage.py"), "review",
                        "--results", str(run), "--source", str(src)],
                       capture_output=True, text=True, env={**os.environ, **env})
    out_file = run / "findings" / "claude-review.json"
    return p, (json.loads(out_file.read_text()) if out_file.exists() else None)


# ---- triage: report-full.html in, annotations out -------------------------
def test_triage_judges_selected_severities_only_and_ignores_invented_ids(stub_env):
    p, out = _run_triage(stub_env, [_finding("a"), _finding("b", "low"), _finding("cfp", "high")],
                         SK_TRIAGE_SEVERITIES="critical high")
    assert p.returncode == 0, p.stderr
    assert set(out["verdicts"]) == {"a", "cfp"}        # low skipped, "invented" dropped
    assert out["verdicts"]["cfp"]["verdict"] == "false_positive"
    assert out["meta"]["counts"] == {"confirmed": 1, "false_positive": 1, "needs_review": 0,
                                     "not_security": 0}
    assert out["meta"]["input"] == "report-full.html"


def test_triage_sees_the_report_and_no_repository(stub_env):
    _run_triage(stub_env, [_finding("a")])
    (call,) = _calls(stub_env)
    assert call["tools"] == "" and call["cwd"] == "/tmp"   # no tools, no repository
    assert "finding id=a" in call["prompt"] and "<report-index>" in call["prompt"]


def test_triage_cannot_add_findings(stub_env):
    _p, out = _run_triage(stub_env, [_finding("a")], SK_CLAUDE_CHECKS="pesel")
    assert "extra_findings" not in out and set(out["verdicts"]) == {"a"}
    assert not any("Checks:" in c["prompt"] for c in _calls(stub_env))


def test_triage_asks_again_for_a_finding_the_model_dropped(stub_env):
    p, out = _run_triage(stub_env, [_finding("a"), _finding("xskip")], SK_TRIAGE_BATCH_SIZE="5")
    assert "asking again" in p.stderr
    assert set(out["verdicts"]) == {"a"}


def test_triage_respects_the_cap_and_orders_code_before_dependencies(stub_env):
    fs = [_finding("sca1", cat="sca"), _finding("sca2", cat="sca"), _finding("code1")]
    _p, out = _run_triage(stub_env, fs, SK_TRIAGE_MAX_FINDINGS="1")
    assert set(out["verdicts"]) == {"code1"}
    assert out["meta"]["not_triaged_over_cap"] == 2


def test_triage_leaves_claudes_own_review_findings_alone(stub_env):
    _p, out = _run_triage(stub_env, [_finding("a"), _finding("ai-001", tools=("claude",))])
    assert set(out["verdicts"]) == {"a"}


def test_a_dismissed_finding_is_annotated_but_is_not_planned_work(stub_env):
    _p, out = _run_triage(stub_env, [_finding("a"), _finding("bns"), _finding("cfp")])
    assert out["verdicts"]["bns"]["verdict"] == "not_security"
    assert out["verdicts"]["cfp"]["verdict"] == "false_positive"
    assert [i for p_ in out["plan"] for i in p_["finding_ids"]] == ["a"]
    assert out["verdicts"]["a"]["plan_rank"] == 1 and "plan_rank" not in out["verdicts"]["bns"]
    assert all("score" in v for v in out["verdicts"].values())     # every finding is prioritised


def test_an_unreadable_report_is_an_error_not_a_crash(stub_env):
    p, out = _run_triage(stub_env, [_finding("a")])
    (stub_env / "report-full.html").write_text("<html></html>")
    p = subprocess.run([sys.executable, "-I", str(ROOT / "triage" / "triage.py"), "triage",
                        "--results", str(stub_env / "run"),
                        "--report", str(stub_env / "report-full.html")],
                       capture_output=True, text=True)
    assert p.returncode == 1 and "not an sastkit interactive report" in p.stderr


def test_unusable_backend_exits_3_without_looping(stub_env, tmp_path):
    bad = tmp_path / "bin" / "claude"
    bad.write_text('#!/bin/sh\necho \'{"type":"result","is_error":true,'
                   '"result":"Failed to authenticate. API Error: 401"}\'\n')
    p, _out = _run_triage(tmp_path, [_finding("a"), _finding("b")], SK_TRIAGE_BATCH_SIZE="1")
    assert p.returncode == 3
    assert p.stderr.count("attempt") == 0           # no retry on an auth failure
    assert "authentication failed" in p.stderr


# ---- review: the whole repository in, findings out ------------------------
def test_review_reads_the_repository_and_returns_findings(stub_env):
    p, out = _run_review(stub_env, SK_CLAUDE_CHECKS="pesel", SK_CLAUDE_CHECK_SEVERITY="high")
    assert p.returncode == 0, p.stderr
    (call,) = _calls(stub_env)
    assert call["tools"] == "Read,Grep,Glob" and call["cwd"].endswith("/src")
    assert len(out["extra_findings"]) == 1
    extra = out["extra_findings"][0]
    assert extra["id"] == "ai-001" and extra["severity"] == "high"       # capped
    assert out["meta"]["checks"][0]["check"] == "pesel"
    assert not (stub_env / "run" / "findings" / "triage.json").exists()


def test_the_general_review_is_on_by_default(stub_env):
    _p, out = _run_review(stub_env)
    (call,) = _calls(stub_env)
    assert "- review:" in call["prompt"] and len(out["extra_findings"]) == 1


def test_the_general_review_can_be_switched_off(stub_env):
    p, out = _run_review(stub_env, SK_CLAUDE_REVIEW_GENERAL="0")
    assert p.returncode == 0 and out is None and _calls(stub_env) == []   # nothing asked


def test_review_unusable_backend_exits_3(stub_env, tmp_path):
    bad = tmp_path / "bin" / "claude"
    bad.write_text('#!/bin/sh\necho \'{"type":"result","is_error":true,'
                   '"result":"Failed to authenticate. API Error: 401"}\'\n')
    p, _out = _run_review(tmp_path)
    assert p.returncode == 3


# --------------------------------------------------------------------------
# folding them into the report
# --------------------------------------------------------------------------
def _tri(verdicts, plan=(), **meta):
    return {"meta": {"backend": "api", "counts": {}, "errors": [], **meta},
            "verdicts": verdicts, "plan": list(plan)}


def _rev(extra=(), **meta):
    return {"meta": {"backend": "api", "errors": [], **meta}, "extra_findings": list(extra)}


def _v(verdict, conf):
    return {"verdict": verdict, "confidence": conf, "reasoning": "because",
            "attack_path": "", "exposure": "internet", "exploitability": 3,
            "effort": "S", "fix_steps": ["x"], "fix_snippet": ""}


def _extra(file="a.py", line=3, **kw):
    return {"id": "ai-001", "title": "SQL injection in search", "file": file, "line": line,
            "severity": "high", "category": "sast", "evidence": "q = ...", "reasoning": "r",
            "effort": "S", "fix_steps": ["parameterise"], "check": "review", **kw}


def _aggregate(results_dir, *extra_args):
    p = subprocess.run([sys.executable, "-I", str(ROOT / "aggregator" / "aggregate.py"),
                        "--results", str(results_dir), *extra_args],
                       capture_output=True, text=True)
    assert p.returncode in (0, 2), p.stderr
    return p


def _findings(results_dir):
    return json.loads((results_dir / "findings" / "findings.json").read_text())


def test_triage_never_removes_or_hides_a_finding(merged):
    results = [dict(r) for r in merged[:3]]
    ids = [r["id"] for r in results]
    n = agg.apply_triage(results, _tri({ids[0]: _v("false_positive", 100),
                                        ids[1]: _v("not_security", 100),
                                        ids[2]: _v("confirmed", 99)}))
    assert n == 3 and len(results) == 3
    assert all("suppressed" not in r["triage"] for r in results)


def test_a_verdict_for_an_unknown_id_is_ignored(merged):
    results = [dict(merged[0])]
    assert agg.apply_triage(results, _tri({"nope": _v("confirmed", 99)})) == 0
    assert "triage" not in results[0] and len(results) == 1


def test_a_verdict_never_touches_the_scanners_own_data(merged):
    r = dict(merged[0])
    before = {k: r[k] for k in ("tools", "confidence", "corroboration", "severity")}
    agg.apply_triage([r], _tri({r["id"]: dict(_v("false_positive", 99), adjusted_severity="low")}))
    assert {k: r[k] for k in before} == before
    assert r["triage"]["adjusted_severity"] == "low"


def test_claude_review_findings_are_a_tool_called_claude_with_a_clean_title(merged):
    results = [dict(merged[0])]
    assert agg.apply_review(results, _rev([_extra()])) == 1
    ai = next(r for r in results if r["id"] == "ai-001")
    assert ai["tools"] == ["claude"] and ai["title"] == "SQL injection in search"
    assert ai["rules"] == ["claude:review"]


def test_a_review_finding_where_a_scanner_also_flagged_is_told_from_a_new_one(merged):
    r0 = dict(merged[0], file="a.py", start_line=4)
    results = [r0]
    agg.apply_review(results, _rev([_extra(line=3), dict(_extra(file="b.py"), id="ai-002")]))
    near, far = (next(r for r in results if r["id"] == i) for i in ("ai-001", "ai-002"))
    assert near["overlaps"] == [r0["id"]] and far["overlaps"] == []
    s = agg.claude_summary(results, _rev(), None)
    assert s["extra_findings"] == 2 and s["found_only_by_claude"] == 1
    assert s["found_with_scanners"] == 1 and s["has_review"] and not s["has_triage"]


def test_model_findings_are_complete_enough_for_every_renderer(merged, tmp_path):
    results = [dict(merged[0])]
    agg.apply_review(results, _rev([_extra()]))
    added = next(r for r in results if r["id"] == "ai-001")
    assert set(merged[0]) <= set(added)            # same keys as a scanner finding
    summary = agg.summarise(results, {"kit": "sastkit", "repository": "r", "languages": "",
                                      "duration_seconds": 0, "generated_at": "now"},
                            {"components": 0, "by_ecosystem": {}}, [])
    agg.write_html(str(tmp_path / "r.html"), summary, results)
    agg.write_printable_html(str(tmp_path / "p.html"), summary, results)


def test_colliding_finding_ids_are_made_unique():
    rs = [{"id": "abc"}, {"id": "abc"}, {"id": "def"}, {"id": "abc"}]
    assert [r["id"] for r in agg.dedupe_ids(rs)] == ["abc", "abc-2", "def", "abc-3"]


def test_claude_has_a_tool_health_row_judged_like_any_tool():
    ok = agg.claude_status("claude", {"errors": [], "duration_seconds": 42}, 1)
    assert ok == {"tool": "claude", "status": "ok", "duration": 42}
    part = agg.claude_status("claude-triage", {"errors": ["batch 2 timed out"]}, 3)
    assert part["status"] == "incomplete" and "timed out" in part["detail"]
    assert agg.claude_status("claude", {"errors": ["401"]}, 0)["status"] == "failed"
    assert agg.claude_status("claude-triage", {"errors": []}, 3, over_cap=7)["status"] == "incomplete"


def test_end_to_end_triage_changes_no_count_and_removes_nothing(results_dir):
    _aggregate(results_dir)
    fj = _findings(results_dir)
    total, ids = fj["summary"]["total"], [f["id"] for f in fj["findings"]]
    crit, other = fj["findings"][0], fj["findings"][1]
    plan = tri.build_plan([_entry(crit["id"], "critical", 5, "internet", "S")])  # wave 0
    t = _tri({crit["id"]: _v("confirmed", 90), other["id"]: _v("false_positive", 100)},
             plan=plan, triaged=2)
    (results_dir / "findings" / "triage.json").write_text(json.dumps(t))
    _aggregate(results_dir, "--triage", str(results_dir / "findings" / "triage.json"))

    fj2 = _findings(results_dir)
    assert [f["id"] for f in fj2["findings"]] == ids        # same findings, same order
    assert fj2["summary"]["total"] == total                 # the false positive still counts
    assert fj2["summary"]["by_severity"] == fj["summary"]["by_severity"]
    assert fj2["summary"]["grade"] == fj["summary"]["grade"]
    assert next(f for f in fj2["findings"] if f["id"] == other["id"])["triage"]["verdict"] \
        == "false_positive"
    assert "claude-triage" in {t["tool"] for t in fj2["summary"]["tool_status"]}

    # triage shows up in report-triaged.html, and nowhere else
    triaged = (results_dir / "report-triaged.html").read_text()
    assert 'id="fixplan"' in triaged and "Wave 0" in triaged and "Show dismissed" not in triaged
    assert 'id="fwave"' in triaged and 'id="prth"' in triaged and "Triaged edition" in triaged
    assert "No finding was removed" in triaged
    assert not (results_dir / "findings" / "fix-plan.md").exists()
    for name in ("report.html", "report-full.html", "report-printable.html"):
        page = (results_dir / name).read_text()
        assert '<h2 id="fixplan">' not in page and '"plan_rank"' not in page, name
    assert fj2["findings"][0]["triage"]["verdict"] == "confirmed"


def test_triage_leaves_report_full_html_as_it_was(results_dir):
    _aggregate(results_dir)
    before = (results_dir / "report-full.html").read_text().split("Generated", 1)[0]
    ids = [f["id"] for f in _findings(results_dir)["findings"]]
    (results_dir / "findings" / "triage.json").write_text(json.dumps(
        _tri({ids[0]: _v("confirmed", 90)}, triaged=1)))
    _aggregate(results_dir, "--triage", str(results_dir / "findings" / "triage.json"))
    full = (results_dir / "report-full.html").read_text()
    assert '"triage"' not in full.split("const DATA = ", 1)[1].split("\n", 1)[0]
    triaged = (results_dir / "report-triaged.html").read_text()
    assert '"triage"' in triaged.split("const DATA = ", 1)[1].split("\n", 1)[0]
    # same findings, same code in both
    assert full.split("const CODE = ", 1)[1].split("\n", 1)[0] \
        == triaged.split("const CODE = ", 1)[1].split("\n", 1)[0]


def test_end_to_end_review_adds_a_tool_and_triage_is_independent(results_dir):
    _aggregate(results_dir)
    total = _findings(results_dir)["summary"]["total"]
    (results_dir / "findings" / "claude-review.json").write_text(json.dumps(
        _rev([_extra()], duration_seconds=7, cost_usd=0.12, model="sonnet",
             checks=[{"check": "review", "found": True, "summary": "one", "count": 1}])))
    _aggregate(results_dir, "--claude-review", str(results_dir / "findings" / "claude-review.json"))

    summary = _findings(results_dir)["summary"]
    assert summary["total"] == total + 1 and summary["by_tool"]["claude"] == 1
    health = {t["tool"]: t for t in summary["tool_status"]}
    assert health["claude"]["status"] == "ok" and "claude-triage" not in health
    assert summary["triage"]["has_review"] and not summary["triage"]["has_triage"]
    assert not (results_dir / "report-triaged.html").exists()   # no triage, no triaged report

    page = (results_dir / "report.html").read_text()
    for needle in ('id="ftool"', 'id="fverdict"', 'data-v="claude_new"', 'class="claudebox"',
                   "found only by Claude"):
        assert needle in page, needle
    assert 'data-v="confirmed"' not in page          # no triage cards without triage
    md = (results_dir / "findings" / "summary.md").read_text()
    assert "## Claude" in md and "Review tool" in md and "Triage" not in md


def test_both_roles_together(results_dir):
    _aggregate(results_dir)
    ids = [f["id"] for f in _findings(results_dir)["findings"]]
    (results_dir / "findings" / "claude-review.json").write_text(json.dumps(_rev([_extra()])))
    (results_dir / "findings" / "triage.json").write_text(json.dumps(
        _tri({ids[0]: _v("confirmed", 90)}, triaged=1)))
    _aggregate(results_dir, "--claude-review", str(results_dir / "findings" / "claude-review.json"),
               "--triage", str(results_dir / "findings" / "triage.json"))
    fj = _findings(results_dir)
    assert len(fj["findings"]) == len(ids) + 1
    assert fj["summary"]["triage"]["has_review"] and fj["summary"]["triage"]["has_triage"]
    assert fj["summary"]["triage"]["judged"] == 1


@pytest.mark.parametrize("flag", ["--triage", "--claude-review"])
def test_a_missing_claude_file_is_reported_not_fatal(results_dir, flag):
    p = _aggregate(results_dir, flag, "/nonexistent.json")
    assert "reporting without" in p.stderr
    assert not (results_dir / "report-triaged.html").exists()


def test_a_run_without_claude_has_no_claude_controls_populated(results_dir):
    _aggregate(results_dir)
    page = (results_dir / "report.html").read_text()
    assert 'class="claudebox"' not in page
    assert "## Claude" not in (results_dir / "findings" / "summary.md").read_text()
