# Security Testing Toolkit

Container-based application security tooling for working through the risks in a
codebase and in what it exposes. The toolkits share one operating model and one
report engine, so their findings look and score the same. Nothing is installed on
the host beyond Docker (macOS or Linux).

| Toolkit | Looks at | Entry point | Docs |
|---|---|---|---|
| [**sastkit**](SAST) | Source code and what ships with it: static analysis, dependencies, secrets, infrastructure as code | `SAST/bin/sastkit` | [SAST/README.md](SAST/README.md) |
| [**dastkit**](DAST) | A running target: web applications and APIs, email and DNS configuration | `DAST/bin/dastkit` | [DAST/README.md](DAST/README.md) |

Each toolkit wraps a set of open-source scanners, runs every one in its own
sandboxed container, and merges what they report into a single result. Which
scanners are included, and how many, changes over time: the per-toolkit README and
`sastkit list` and the DAST README are the source of truth.

## How the toolkits work

- **One entry point, one script per tool, every tool in a container.** Adding a
  scanner means adding a script, not changing the engine.
- **Correlation, not a pile of output.** Findings that describe the same defect are
  merged and scored by how many independent tools agree. Weak single-source
  findings are ranked down or filtered.
- **Failures are visible.** A tool that crashes or cannot analyse its target is
  reported as such, never silently counted as "no findings".
- **Contained by design.** Containers drop their capabilities and, where possible,
  have no network. sastkit mounts the repository read-only and writes results
  elsewhere. dastkit sends real traffic, so it shows its plan before running.
- **One report engine.** The same `aggregate.py` produces interactive and printable
  HTML, a Markdown summary, JSON and SARIF for both kits, with severity filtering
  and a CI gate (`--fail-on`).
- **Optional Claude integration, off by default.** A review role that looks for what
  scanners miss and a triage role that adds verdicts and a fix plan. It cannot add,
  remove or re-count findings.
- **Tested.** Each kit has a fast `make test` (no Docker) and a `selftest` that
  fails if a tool silently contributes nothing.

## Getting started

Each toolkit has its own install, configuration and option reference; start there.

```bash
# source code
cd SAST && ./bin/sastkit update && ./bin/sastkit doctor
./bin/sastkit scan /path/to/repo

# a running target
cd DAST && ./bin/dastkit init && ./bin/dastkit doctor
./bin/dastkit scan example.com
```

> dastkit sends real traffic. Get **written authorisation** before scanning any
> target you do not own.

## Licence and author

Apache-2.0, copyright Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>. See
[`LICENSE`](LICENSE) and [`NOTICE`](NOTICE); each toolkit carries its own copy
([sastkit](SAST/NOTICE), [dastkit](DAST/NOTICE)) with the licences of the scanners
it runs. Those scanners are not redistributed here and keep their own licences,
two of which (Brakeman, Bearer) restrict commercial use in ways described there.
