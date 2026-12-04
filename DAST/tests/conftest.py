# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""Shared fixtures for the aggregator tests.

`report/aggregate.py` is not a package and has no importable name — it is
COPYied into its own image and run as a script. Loading it by path here keeps it
that way: the tests exercise exactly the file that ships, with no packaging
scaffolding invented purely to make it testable.

The same file ships in sastkit, so a change made for one toolkit that breaks the
other fails here as well as there.
"""
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_SCAN = Path(__file__).resolve().parent / "fixtures" / "scan"


def _load_aggregate():
    path = ROOT / "report" / "aggregate.py"
    spec = importlib.util.spec_from_file_location("dastkit_aggregate", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["dastkit_aggregate"] = module
    spec.loader.exec_module(module)
    return module


agg = _load_aggregate()


@pytest.fixture(scope="session")
def ag():
    """The aggregator module under test."""
    return agg


@pytest.fixture(scope="session")
def scan_dir():
    """The checked-in fixture scan directory, read-only."""
    return FIXTURE_SCAN


@pytest.fixture(scope="session")
def loaded(scan_dir):
    """Every fixture parsed into raw findings, before correlation."""
    return agg.load_all_dynamic(str(scan_dir))


@pytest.fixture(scope="session")
def merged(loaded):
    """The fixtures correlated and merged — what the report is built from."""
    _scan, findings, _seen = loaded
    return [agg.merge_cluster(c) for c in agg.correlate(findings)]


@pytest.fixture
def results_dir(tmp_path, scan_dir):
    """A writable copy of the fixture scan, laid out as a real one leaves it."""
    out = tmp_path / "scan"
    shutil.copytree(scan_dir, out)
    shutil.rmtree(out / "findings", ignore_errors=True)
    for stale in out.glob("*.html"):
        stale.unlink()
    for stale in list(out.glob("*.json")) + list(out.glob("*.sarif")) + list(out.glob("*.md")):
        if stale.name != "_manifest.json":
            stale.unlink()
    return out


def by_tool(findings, tool):
    return [f for f in findings if f["tool"] == tool]


def read(path):
    return json.loads(Path(path).read_text())
