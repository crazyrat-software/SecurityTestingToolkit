# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""Where every container image comes from.

The rule: a scanner runs from its vendor's own published image, at the location
the vendor's documentation names — never a third-party rebuild. Only where no
vendor image does the job is one built here, and then it starts from the vendor's.

This table is the record of what was checked against each vendor's repository and
registry listing. An image that is not in the vendor's namespace fails here, so
swapping one in is a deliberate act, not a drive-by edit.
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
CONF = (ROOT / "config" / "sastkit.conf").read_text()

IMAGES = dict(re.findall(r'^(IMG_\w+)="([^"]+)"', CONF, re.M))

# variable -> the image prefixes the vendor publishes under
VENDOR_NAMESPACES = {
    "IMG_SEMGREP":    ("semgrep/semgrep:",),                    # Semgrep, Inc.
    "IMG_BEARER":     ("bearer/bearer:", "ghcr.io/bearer/bearer:"),
    "IMG_TRIVY":      ("aquasec/trivy:", "ghcr.io/aquasecurity/trivy:"),
    "IMG_GRYPE":      ("anchore/grype:", "ghcr.io/anchore/grype:"),
    "IMG_SYFT":       ("anchore/syft:", "ghcr.io/anchore/syft:"),
    "IMG_OSV":        ("ghcr.io/google/osv-scanner:",),
    "IMG_GITLEAKS":   ("ghcr.io/gitleaks/gitleaks:",),          # the project's own org
    "IMG_TRUFFLEHOG": ("trufflesecurity/trufflehog:", "ghcr.io/trufflesecurity/trufflehog:"),
    "IMG_HADOLINT":   ("hadolint/hadolint:", "ghcr.io/hadolint/hadolint:"),
    "IMG_GOSEC":      ("securego/gosec:", "ghcr.io/securego/gosec:"),
    "IMG_NJSSCAN":    ("opensecurity/njsscan:",),               # linked from njsscan's README
    "IMG_CHECKOV":    ("bridgecrew/checkov:",),                 # linked from Checkov's README
    "IMG_BRAKEMAN":   ("presidentbeef/brakeman:",),             # linked from Brakeman's README
    "IMG_SHELLCHECK": ("koalaman/shellcheck:",),                # the project's own namespace
    "IMG_PMD_BASE":   ("eclipse-temurin:",),                    # Docker Official Image
    "IMG_PSALM_BASE": ("php:",),                                # Docker Official Image
    "IMG_PSALM_COMPOSER": ("composer:",),                       # Docker Official Image
    "IMG_BANDIT_BASE": ("ghcr.io/pycqa/bandit/bandit:",),       # PyCQA
    # Docker Official Image
    "IMG_BUSYBOX":    ("busybox:",),
}

# Built here, from the Dockerfiles in docker/ and aggregator/.
BUILT_LOCALLY = {"IMG_BANDIT", "IMG_PMD", "IMG_PSALM", "IMG_REPORT", "IMG_BEARER_LOCAL", "IMG_TRIAGE"}

# Namespaces that are other people's copies of somebody else's tool.
KNOWN_THIRD_PARTY = ("zricethezav/",)   # Gitleaks' author's personal Docker Hub account


def test_every_image_variable_is_accounted_for():
    unknown = set(IMAGES) - set(VENDOR_NAMESPACES) - BUILT_LOCALLY
    assert not unknown, f"{sorted(unknown)} have no recorded vendor; add them to this table"


@pytest.mark.parametrize("var", sorted(VENDOR_NAMESPACES))
def test_image_comes_from_the_vendors_namespace(var):
    image = IMAGES[var]
    assert image.startswith(VENDOR_NAMESPACES[var]), \
        f"{var}={image} is not under the vendor's namespace {VENDOR_NAMESPACES[var]}"


def test_no_third_party_namespace_is_used_anywhere():
    for var, image in IMAGES.items():
        assert not image.startswith(KNOWN_THIRD_PARTY), f"{var} uses a third-party copy: {image}"


def test_locally_built_images_have_a_dockerfile():
    assert (ROOT / "docker" / "Dockerfile.bandit").is_file()
    assert (ROOT / "aggregator" / "Dockerfile").is_file()
    assert BUILT_LOCALLY == {v for v in IMAGES if v in BUILT_LOCALLY}


def test_the_bandit_build_starts_from_the_vendors_image():
    dockerfile = (ROOT / "docker" / "Dockerfile.bandit").read_text()
    assert re.search(r"^ARG BASE=ghcr\.io/pycqa/bandit/bandit:", dockerfile, re.M)
    assert re.search(r"^FROM \$\{BASE\}", dockerfile, re.M)
    assert IMAGES["IMG_BANDIT_BASE"].startswith("ghcr.io/pycqa/bandit/bandit:")


def test_no_dockerfile_builds_a_scanner_the_vendor_already_ships():
    """njsscan, Checkov, gosec and Brakeman used to be installed here from pip, gem
    and `go install`. Each has a vendor image, and a build that reinstalls them is
    exactly the drift this rule exists to stop."""
    for path in (ROOT / "docker").glob("Dockerfile.*"):
        text = path.read_text()
        for tool in ("njsscan", "checkov", "gosec", "brakeman"):
            assert not re.search(rf"(install|gem install|pipx install)\s+[^\n]*\b{tool}\b",
                                 text), f"{path.name} installs {tool} itself"


def test_the_old_all_in_one_dockerfiles_are_gone():
    for name in ("Dockerfile.python", "Dockerfile.go", "Dockerfile.ruby"):
        assert not (ROOT / "docker" / name).exists()
