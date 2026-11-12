# AppSec-Tools

Two container-based application security toolkits that share one operating model
and one report engine. Nothing is installed on the host beyond Docker (macOS or
Linux).

| Toolkit | Tests | Entry point | Docs |
|---|---|---|---|
| [**sastkit**](SAST) | Source code at rest (SAST / SCA / secrets / IaC) | `SAST/bin/sastkit` | [SAST/README.md](SAST/README.md) |
| [**dastkit**](DAST) | A running host, domain or API (web / email / DNS) | `DAST/bin/dastkit.sh` | [DAST/README.md](DAST/README.md) |

## SAST — sastkit

Scans a repository with 14 open-source scanners, each in its own sandboxed container.

- **Broad coverage:** SAST (Semgrep, Bearer, Bandit, njsscan, gosec, Brakeman), SCA (Trivy, Grype, OSV-Scanner), SBOM (Syft), secrets (Gitleaks, TruffleHog) and IaC (Checkov, hadolint). Language-specific tools run only when the stack is detected.
- **Cross-tool correlation:** findings describing the same defect are merged and scored by how many independent tools agree; single-source, low-precision findings are ranked down or filtered with `--min-confidence`.
- **Failures are visible:** a crashed tool produces a banner in the report instead of silent partial coverage.
- **Read-only by design:** the repository is mounted read-only, containers run with all capabilities dropped and (mostly) no network, and `selftest` proves the repo is untouched.
- **Optional Claude integration (off by default):** a *review* role that reads the repo to find what scanners miss, and a *triage* role that annotates the report with verdicts and a ranked fix plan. It cannot add, remove or re-count findings.
- **Reports:** interactive HTML, printable HTML, HTML with code snippets, Markdown summary, JSON and SARIF (GitHub code scanning), plus a CycloneDX/SPDX SBOM.
- **CI-friendly:** `--fail-on <severity>` gate, `--severity` filtering, `--offline` mode, image pinning, and timestamped runs under `reports/<repo>/`.
- **Single config file:** `config/sastkit.conf`; per-repo overrides go in `config/<repo>/sastkit.conf`.

```bash
./bin/sastkit update && ./bin/sastkit doctor
./bin/sastkit scan ~/code/my-api --fail-on high
```

## DAST — dastkit

Scans a live target with 15 open-source tools across three scope groups: **web**, **email** and **DNS**.

- **Wide scope:** ZAP (spider, active scan, API scan from OpenAPI), Nuclei, Nikto, WhatWeb, wafw00f, Nmap, testssl.sh, swaks, checkdmarc, dnsrecon, subfinder, theHarvester, dnsx, dnstwist and more. Every group is covered by at least two independent tools.
- **Same correlation and scoring as sastkit**, with CVSS computed from the tool's vector and evidence (request, response, repro command) kept on each finding.
- **Guided, interactive workflow:** choose scope, optional passive recon and subdomain widening, then review the full task plan before anything runs; `--auto` for scheduled runs.
- **Long scans are resumable:** `pause`, `resume`, `status` and `list`; `Ctrl+C` leaves the scan resumable.
- **WAF-aware:** wafw00f runs first, and `--throttle` slows every rate knob so a scan can get past a WAF.
- **Built to test, not exploit:** no mail is ever sent, enumeration uses control accounts, and the plan is shown up front.
- **Reports:** interactive, printable and full (evidence-laid-out) HTML, Markdown, JSON and SARIF, with `--severity` filtering and the raw output of every tool kept as an evidence trail.
- **Optional Claude integration (off by default):** a *review* role over the captured tool output and a *triage* role over `report-full.html` that adds verdicts and a ranked fix plan, as in sastkit. It cannot add, remove or re-count findings.
- **Limitations:** unauthenticated scanning only; sequential execution, so large scans take hours.

> DAST sends real traffic. Get **written authorisation** before scanning any target.

```bash
./bin/dastkit.sh init && ./bin/dastkit.sh doctor
./bin/dastkit.sh scan example.com --scope web,email --fail-on high
```

## Shared design

- One entrypoint, one file per tool (`tools/NN-<id>.sh`), every tool in a container.
- The same `aggregate.py` report engine is used by both kits, so static and dynamic findings share one schema.
- Each kit has a fast `make test` (no Docker) and a `make selftest` that fails if any tool silently contributes nothing.

See the per-toolkit READMEs for installation, configuration and full option reference.
