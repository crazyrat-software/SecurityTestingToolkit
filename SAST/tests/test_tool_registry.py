# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""The tool registry, and its agreement with the aggregator.

sastkit is two halves that never call each other: shell scripts declare and run
the tools, and a Python aggregator interprets what they wrote. Nothing at
runtime notices when the two drift apart — a tool added to `tools/` but missing
from `CATEGORY_OF_TOOL` is simply filed as SAST for ever, silently.

These tests are that missing link.
"""
import re
from pathlib import Path

# Built here, so there is no registry digest to pin. IMG_BANDIT_BASE is not in
# this set: it is the vendor image the bandit build starts from, and is pinned.
LOCAL_IMAGES = ("IMG_BANDIT", "IMG_PMD", "IMG_PSALM", "IMG_REPORT", "IMG_BEARER_LOCAL", "IMG_TRIAGE")

import pytest

ROOT = Path(__file__).resolve().parent.parent
TOOL_FILES = sorted(ROOT.joinpath("tools").glob("[0-9]*.sh"))
FIELD = re.compile(r'^(tool_[a-z_]+)=(".*?"|[^\s#]*)', re.M)


def meta(path):
    """Read a tool script's metadata block without executing it."""
    return {k: v.strip('"') for k, v in FIELD.findall(path.read_text())}


ALL_META = {p.name: meta(p) for p in TOOL_FILES}
IDS = [(name, m["tool_id"]) for name, m in ALL_META.items() if m.get("tool_id")]


def test_there_are_tools_to_test():
    assert len(TOOL_FILES) >= 14


@pytest.mark.parametrize("name", sorted(ALL_META))
def test_every_tool_declares_the_full_metadata_block(name):
    """bin/sastkit resets each field before sourcing, so an omitted one is empty
    rather than inherited — which shows up as a tool that never runs."""
    m = ALL_META[name]
    for field in ("tool_id", "tool_name", "tool_category", "tool_image",
                  "tool_langs", "tool_net", "tool_precision", "tool_desc"):
        assert m.get(field), f"{name} does not set {field}"


@pytest.mark.parametrize("name", sorted(ALL_META))
def test_every_tool_defines_a_run_function(name):
    assert "tool_run()" in (ROOT / "tools" / name).read_text()


def test_tool_ids_are_unique():
    ids = [i for _n, i in IDS]
    assert len(set(ids)) == len(ids), "two tools share an id; one will overwrite the other"


@pytest.mark.parametrize("name,tool_id", IDS)
def test_the_category_matches_the_aggregators(ag, name, tool_id):
    """A mismatch silently reclassifies findings and changes how they correlate:
    correlation only ever compares findings within one category."""
    assert ag.CATEGORY_OF_TOOL.get(tool_id) == ALL_META[name]["tool_category"] \
        or ALL_META[name]["tool_category"] == "sbom", \
        f"{tool_id}: tools/ says {ALL_META[name]['tool_category']}, " \
        f"aggregate.py says {ag.CATEGORY_OF_TOOL.get(tool_id)}"


@pytest.mark.parametrize("name,tool_id", IDS)
def test_the_precision_matches_the_aggregators(ag, name, tool_id):
    """Declared in two places, and it is the confidence score that depends on it."""
    declared = int(ALL_META[name]["tool_precision"])
    if tool_id == "syft":
        assert declared == 0, "Syft is an inventory, not a scanner"
        return
    assert ag.TOOL_PRECISION.get(tool_id) == declared, \
        f"{tool_id}: tools/ says {declared}, aggregate.py says {ag.TOOL_PRECISION.get(tool_id)}"


@pytest.mark.parametrize("name,tool_id", IDS)
def test_every_tool_image_is_defined(name, tool_id):
    """An undefined IMG_ variable expands to empty and `docker run ""` fails
    with a message that names nothing useful."""
    tags = (ROOT / "config" / "sastkit.conf").read_text()
    image_var = ALL_META[name]["tool_image"].lstrip("$")
    assert re.search(rf'^{re.escape(image_var)}=', tags, re.M), \
        f"{tool_id} uses {image_var}, which config/sastkit.conf does not define"


@pytest.mark.parametrize("name", sorted(ALL_META))
def test_network_access_is_declared_as_a_boolean(name):
    assert ALL_META[name]["tool_net"] in ("0", "1")


@pytest.mark.parametrize("name", sorted(ALL_META))
def test_no_tool_writes_anywhere_but_out(name):
    """The whole containment argument: /src is read-only and /out is the only
    writable mount. A path anywhere else means a tool that fails, or worse."""
    body = (ROOT / "tools" / name).read_text()
    for match in re.finditer(r'(?:--output|-o|--report-path|-out)[= ](/\S+)', body):
        path = match.group(1)
        assert path.startswith("/out/") or path == "/out", \
            f"{name} writes to {path}, which is not under /out"


@pytest.mark.parametrize("name", sorted(ALL_META))
def test_no_tool_bypasses_the_sandbox_helper(name):
    """Every container has to go through sk_docker_run, which is where the
    read-only mount, the capability drop and the resource limits are applied."""
    body = (ROOT / "tools" / name).read_text()
    # `docker` at the start of a command, not the word inside a string or a
    # language name — several tools legitimately mention "docker" in tool_langs.
    invocation = re.compile(r'(?:^|[;&|]|\$\()\s*docker\s+(\S+)', re.M)
    for line in body.splitlines():
        if line.strip().startswith("#"):
            continue
        for verb in invocation.findall(line):
            # The one exception, and it is cleanup: several tools try a v2 CLI
            # form and have to remove the dead container before the fallback.
            assert verb == "rm", \
                f"{name} calls `docker {verb}` directly, outside sk_docker_run: {line.strip()}"


def test_every_tool_the_readme_lists_exists():
    """The README's table is the project's public promise about coverage."""
    readme = (ROOT / "README.md").read_text()
    for _name, tool_id in IDS:
        assert re.search(rf'\b{re.escape(tool_id)}\b', readme, re.I), \
            f"{tool_id} is not mentioned in the README"


def test_the_aggregator_knows_every_registered_tool(ag):
    """A tool whose output the aggregator cannot categorise contributes nothing
    but a misfiled row."""
    for _name, tool_id in IDS:
        if tool_id == "syft":
            continue
        assert tool_id in ag.CATEGORY_OF_TOOL, f"aggregate.py has never heard of {tool_id}"


def test_sarif_producing_tools_are_registered_with_the_loader(ag):
    """load_all() keys parsers off the filename stem; a tool writing
    <id>.sarif under a name the map does not know still works, but one writing
    a differently-named file is dropped without a word."""
    assert set(ag.SARIF_TOOLS.values()) <= set(ag.CATEGORY_OF_TOOL)


# ---------------------------------------------------------------------------
# image pinning
# ---------------------------------------------------------------------------

def test_the_lock_file_pins_every_upstream_image():
    """A checkout that ships a lock file has to pin all of it. One floating tag
    among nine pins is worse than none: the scan looks reproducible and is not."""
    lock_path = ROOT / "config" / "images.lock"
    if not lock_path.is_file():
        pytest.skip("this checkout floats; nothing to verify")
    lock = lock_path.read_text()
    tags = (ROOT / "config" / "sastkit.conf").read_text()

    upstream = [v for v in re.findall(r'^(IMG_\w+)=', tags, re.M)
                if v not in LOCAL_IMAGES]
    for var in upstream:
        match = re.search(rf'^{var}="([^"]+)"', lock, re.M)
        assert match, f"{var} is not pinned in config/images.lock"
        assert "@sha256:" in match.group(1), f"{var} is a tag, not a digest"


def test_locally_built_images_are_not_in_the_lock_file():
    """They have no registry digest; their Dockerfile is what reproduces them."""
    lock_path = ROOT / "config" / "images.lock"
    if not lock_path.is_file():
        pytest.skip("this checkout floats")
    lock = lock_path.read_text()
    for var in LOCAL_IMAGES:
        assert not re.search(rf'^{var}=', lock, re.M), f"{var} cannot be digest-pinned"


def test_pins_never_lose_an_image_the_config_declares():
    """`sastkit pin` enumerates SK_UPSTREAM_IMAGES rather than reading the tags
    file, so the two can silently drift out of step."""
    sastkit = (ROOT / "bin" / "sastkit").read_text()
    declared = re.search(r'SK_UPSTREAM_IMAGES="(.*?)"', sastkit, re.S)
    assert declared, "bin/sastkit no longer declares SK_UPSTREAM_IMAGES"
    listed = {w for w in declared.group(1).split() if w.startswith("IMG_")}
    tags = (ROOT / "config" / "sastkit.conf").read_text()
    upstream = {v for v in re.findall(r'^(IMG_\w+)=', tags, re.M)
                if v not in LOCAL_IMAGES}
    assert listed == upstream, \
        f"pin would miss {upstream - listed} and invent {listed - upstream}"
