# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""Shared fixtures for the aggregator tests.

`aggregator/aggregate.py` is not a package and has no importable name — it is
COPYied into its own image and run as a script. Loading it by path here keeps it
that way: the tests exercise exactly the file that ships, with no packaging
scaffolding invented purely to make it testable.
"""
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_RAW = Path(__file__).resolve().parent / "fixtures" / "raw"


def _load_aggregate():
    path = ROOT / "aggregator" / "aggregate.py"
    spec = importlib.util.spec_from_file_location("sastkit_aggregate", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["sastkit_aggregate"] = module
    spec.loader.exec_module(module)
    return module


agg = _load_aggregate()


@pytest.fixture(scope="session")
def ag():
    """The aggregator module under test."""
    return agg


@pytest.fixture(scope="session")
def raw_dir():
    """The checked-in fixture `raw/` directory, read-only."""
    return FIXTURE_RAW


@pytest.fixture(scope="session")
def loaded(raw_dir):
    """Every fixture parsed into raw findings, before correlation."""
    findings, sarif_runs, seen = agg.load_all(str(raw_dir))
    return findings, sarif_runs, seen


@pytest.fixture(scope="session")
def merged(loaded):
    """The fixtures correlated and merged — what the report is built from."""
    findings, _runs, _seen = loaded
    return [agg.merge_cluster(c) for c in agg.correlate(findings)]


@pytest.fixture
def results_dir(tmp_path, raw_dir):
    """A writable results directory laid out the way a real scan leaves one."""
    out = tmp_path / "results"
    shutil.copytree(raw_dir, out / "raw")
    return out


def finding(ag_module, tool, **kw):
    """A raw finding with sensible defaults, for correlation tests."""
    kw.setdefault("category", ag_module.CATEGORY_OF_TOOL.get(tool, "sast"))
    return ag_module.new_finding(tool, **kw)


def read(path):
    return json.loads(Path(path).read_text())
