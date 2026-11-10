# sastkit

A SAST/SCA toolkit driven from macOS or Linux, executed entirely in containers.

Fourteen open-source scanners run against a repository, their output is
normalised into one schema, findings that describe the same defect are
**correlated across tools**, and the result is scored by how many independent
tools agree. Nothing is installed on the host beyond Docker, and the only host
directory any container ever sees is the repository under test.

---

## Why more than one tool

Every scanner has a different analysis model and a different advisory feed, so
each one misses things the others catch. Running several and merging naively
just produces a longer list. The value is in what the overlap tells you:

- **A finding two independent tools agree on is very likely real.** It scores
  higher and sorts first.
- **A finding only one low-precision tool reports is where false positives
  live.** It is kept, but pushed down the queue — and `--min-confidence` can
  suppress it entirely.
- **Three independent vulnerability databases** (Aqua's, Anchore's, and OSV.dev)
  disagree regularly about which advisories affect which versions. Where they
  disagree on severity, the report says so rather than silently picking one.
- **A tool that crashed is reported as crashed.** Silent partial coverage is the
  most dangerous failure mode a scanner pipeline has, so the report leads with a
  banner when anything did not finish.

## Tools

| Tool | Category | Runs when | What only it contributes |
|---|---|---|---|
| [Semgrep](https://semgrep.dev) | SAST | always | Broadest rule coverage; the spine others corroborate |
| [Bearer](https://github.com/Bearer/bearer) | SAST | app code present | Sensitive-data (PII/PHI) flow tracking |
| [Bandit](https://github.com/PyCQA/bandit) | SAST | Python | Python-specific crypto and subprocess checks |
| [njsscan](https://github.com/ajinabraham/njsscan) | SAST | JS/TS | Express-specific sinks and middleware config |
| [gosec](https://github.com/securego/gosec) | SAST | Go | Type-checked analysis via `go/packages` |
| [Brakeman](https://brakemanscanner.org) | SAST | Rails | Rails-aware taint tracking |
| [Trivy](https://trivy.dev) | SCA | always | Aqua feed + secrets + IaC + licences |
| [Grype](https://github.com/anchore/grype) | SCA | always | Anchore feed, independent matching logic |
| [OSV-Scanner](https://google.github.io/osv-scanner/) | SCA | always | OSV.dev — usually first to carry new advisories |
| [Syft](https://github.com/anchore/syft) | SBOM | always | CycloneDX + SPDX inventory |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets | always | Working tree **and git history** |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Secrets | always | 800+ provider detectors, largely disjoint from Gitleaks |
| [Checkov](https://www.checkov.io) | IaC | TF/K8s/CFN/Docker | Cross-resource graph policies |
| [hadolint](https://github.com/hadolint/hadolint) | IaC | Dockerfiles | ShellCheck inside `RUN` instructions |

Twelve of the fourteen are OSI-licensed and free for commercial use. Two are
not: **Brakeman** is free to use but requires a paid licence for commercial use,
and **Bearer** is Elastic-2.0, which forbids offering it as a hosted service.
`SK_DISABLE="brakeman bearer"` drops both. [`NOTICE`](NOTICE) has the full table
and the exact terms.

---

## Install

Requires bash, Docker (Desktop, Colima, Rancher or plain Engine) and about 8 GB
of disk. Nothing else — no Python, no Node, no scanner. macOS and Linux; the
host code is written for bash 3.2, the version macOS still ships.

```bash
git clone <this repo> sastkit && cd sastkit
./bin/sastkit update     # pulls the vendors' images, builds the two local ones
./bin/sastkit doctor     # verifies the host
```

Optionally put it on your PATH:

```bash
ln -s "$PWD/bin/sastkit" /usr/local/bin/sastkit
```

## Use

```bash
sastkit scan ~/code/my-api            # scan a repository
sastkit scan .                        # scan the current directory
open "$(sastkit path ~/code/my-api)/report.html"     # xdg-open on Linux
```

The scanned repository is never written to. Every scan gets its own timestamped
directory in this checkout, `reports/<repository-name>/<timestamp>/`, so
`~/code/my-api` above reports to something like
`reports/my-api/20261016T130349Z/`. `reports/my-api/latest` always points at the
newest run, and earlier runs are kept.

Useful variations:

```bash
sastkit scan . --only semgrep,trivy,gitleaks   # a fast subset
sastkit scan . --fail-on high                  # exit 2 if anything high+ survives
sastkit scan . --min-confidence 45             # hide low-confidence single-source noise
sastkit scan . --severity critical,high        # report only these severities
sastkit scan . --offline                       # no network; use cached databases
sastkit scan . --all-tools                     # ignore stack detection
sastkit scan . --semgrep-respect-ignore        # semgrep honours .gitignore/.semgrepignore (SK_SEMGREP_SCAN_ALL=0, the shipped default)
sastkit report .                               # re-render without re-scanning
sastkit report reports/my-api/20261016T130349Z  # re-render one specific run
sastkit report my-api                          # or just name the repo (newest run)
sastkit report my-api/20261016T130349Z         # or name the repo and the run
sastkit report my-api --severity high          # re-render showing only high+ ...
sastkit path ~/code/my-api                     # print where the newest run is
```

`sastkit list`, `sastkit doctor`, `sastkit selftest`, `sastkit clean`,
`sastkit pin` and `sastkit unpin` round out the command set; `sastkit --help`
documents every flag.

## Output

Nothing is written inside the repository under test. Every scan writes to a
central tree instead, one directory per repository and one per run:

```
reports/
└── my-api/                          # from ~/code/my-api
    ├── latest -> 20261016T130349Z   # the newest run
    ├── 20261016T130349Z/            # a run: <timestamp> is UTC, so runs sort by name
    │   ├── report.html
    │   ├── report-printable.html
    │   ├── report-full.html
    │   ├── findings/                # everything that is not an HTML report:
    │   │   ├── findings.json  summary.json  summary.md
    │   │   └── sastkit.sarif  merged.sarif
    │   └── raw/                     # each tool's native output
    └── 20261009T060012Z/            # the previous run, untouched
```

The timestamp is in the directory name, in `raw/_manifest.json` (`timestamp`,
`started_at`, `finished_at`), in `findings.json` / `summary.json`, and in the
header of every report, which says both when the scan ran and when the report was
generated — they differ after `sastkit report`. Two runs started in the same
second get a `-2` suffix rather than sharing a directory.

`SK_REPORTS_DIR` relocates the tree — absolute, or relative to the sastkit
checkout. It is not one of the six keys a scanned repository's own `.sastkit.conf`
may set, since that would let the code under test choose where the host writes.
Repositories sharing a basename share a `reports/<name>/` directory; the scan warns
when the previous run there came from a different path.

Written to `reports/<repository-name>/<timestamp>/` — the three HTML reports in
its root, the tools' own output in `raw/`, and every other file in `findings/`:

| File | Purpose |
|---|---|
| `report.html` | Self-contained interactive report — search, sort, filter, expand |
| `report-printable.html` | The same findings as a paged white document, for print or PDF |
| `report-full.html` | The interactive report plus the code each finding is about; search covers the code, still one self-contained file |
| `findings/summary.md` | Markdown table suitable for a pull request comment |
| `findings/findings.json` | Correlated findings plus summary statistics |
| `findings/sastkit.sarif` | Correlated findings as SARIF, for GitHub code scanning |
| `findings/merged.sarif` | Every tool's original SARIF run, unmodified |
| `raw/sbom.cdx.json` | CycloneDX SBOM (SPDX alongside it) |
| `raw/` | Every tool's untouched native output, plus per-tool logs |

Nothing needs adding to the scanned repository's `.gitignore` — sastkit leaves no
files there to ignore.

### Choosing what is reported

Filtering by severity is one setting, `SK_REPORT_SEVERITIES` in
`config/sastkit.conf` (or `--severity` on `scan` and `report`):

```bash
sastkit scan . --severity critical,high       # a short, actionable report
SK_REPORT_SEVERITIES="all"                    # the default
```

Findings of an unlisted severity are left out of every report file and counted in
a notice at the top of each ("20 further findings … are not shown"), so a narrowed
report cannot be mistaken for a clean one. They are not lost: `raw/` still holds
every tool's complete output. **The `--fail-on` gate always looks at every
finding**, so narrowing a report can never turn a failing scan into a passing one.

### report-full.html — findings with their code

In the expanded detail of each finding, the interactive `report-full.html` shows the lines of source it is about, with
line numbers, the flagged lines highlighted and a few lines of context
(`SK_REPORT_CONTEXT_LINES`, `SK_REPORT_MAX_SNIPPET_LINES`). The code is read from
the repository itself — mounted read-only into the aggregator, which still has no
network — so every finding gets the same window whichever tool raised it. For a
dependency finding the line that names the package in the lockfile is shown. If
the repository has since moved, the report falls back to the snippets the tools
captured and says so.

Two things to know before sharing it. It quotes your source code, so treat the
file like the source. And sensitive values are masked, not printed (see below).

### Masking secrets and personal data

Every report — `report.html`, `report-printable.html`, `report-full.html`,
`report-triaged.html`, `summary.md`, `findings.json`, `sastkit.sarif` and
`merged.sarif` — is passed through one masking step before it is written, so no
format can print what another one hid. A masked value keeps a couple of
characters at each end around a `[REDACTED]` marker:

    JWT = "eyJhbGciOiJIUzI1NiIs…"   ->   JWT = "ey[REDACTED]5c"

- `SK_REPORT_REVEAL_CHARS` (default `2`) sets how many characters stay visible per
  side; `0` hides values completely. Never more than 1/10 of a value is shown per
  side, so short values (passwords, a PESEL) are masked almost or entirely.
- The formats are listed in `config/sensitive-data.toml`: JWT, cloud and VCS
  tokens, passwords in URLs and `password = …` assignments, PESEL and NIP
  (checksum-validated), IBAN, payment cards (Luhn), US SSN. Copy a `[[rule]]`
  block to add your own, set `enabled = false` to drop one; the file explains each
  field. An invalid rule stops the run instead of masking less than you expect.
  `SK_SENSITIVE_RULES` points at another file.
- The rules are applied to every string of every finding and to **every** code line
  quoted in a report, not only to lines a secrets tool flagged. On flagged lines
  anything value-shaped is masked too, and PEM private-key bodies always are.
- `SK_REPORT_REDACT_SECRETS=0` / `--no-redact` turns all of it off.

`raw/` is the tools' own output, kept as an evidence trail, and is **not** masked;
keep it out of anything you share (`SK_KEEP_RAW=0` deletes it). `SK_REPORT_FULL=0`
or `--no-full-report` skips the code report.

### Two editions of the same report

`report.html` is for reading on a screen. It has a search box, sortable columns,
severity and category filters, and rows that expand into the full detail. None of
that state is persisted — no `localStorage`, no cookie, nothing in the URL — so a
reload returns the page to the view everybody else sees, and a link to the file
means one thing rather than several.

`report-printable.html` is for paper and for PDF export. It is a separate
rendering rather than a print stylesheet over the first one, because on paper a
filter that cannot be changed silently hides evidence and a collapsed row prints
as nothing at all. It carries no `<script>`, no form control and nothing hidden:
white background, every finding laid out in full and numbered (`C-01`, `H-14`) so
a printed copy can be cited, CSS paging that keeps a finding off a page break,
and — in print only — the full address printed beside every reference link.

Open it and print, or:

```bash
chrome --headless --no-pdf-header-footer \
  --print-to-pdf=scan.pdf reports/my-api/latest/report-printable.html
```

### Where a finding points you

Every finding carries links to primary sources, in both editions and in
`findings.json`:

| Kind | Source |
|---|---|
| `cve` | The CVE Program record at [cve.org](https://www.cve.org) and the NVD entry |
| `advisory` | The [GitHub Advisory Database](https://github.com/advisories) |
| `cwe` | [MITRE's CWE](https://cwe.mitre.org) definition of the weakness class |
| `guidance` | How to fix it: the [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org), [MDN](https://developer.mozilla.org) or [Snyk Learn](https://learn.snyk.io) |
| `package` | Advisories for the dependency: [OSV](https://osv.dev) and [Snyk](https://security.snyk.io) |
| `tool` | Whatever rule documentation the scanner itself supplied, labelled with its host |

Identifier links are built around identifiers the tools reported, so a wrong id
lands on a registry page saying so rather than on a wrong answer. Guidance links
are never generated from a slug: they are a fixed table in `aggregator/aggregate.py`,
every entry of which was fetched and confirmed to resolve, and a test asserts
that no link sastkit chooses points anywhere but the hosts listed above.

### How a finding is scored

```
confidence = severity base (5–45)
           + corroboration bonus (15 per additional independent tool, max 30)
           + mean tool precision (0–15)
           + 8   if a fixed version is known
           + 10  if a secret was verified live
           + 5   if a CVE is attached
           − 12  if a single low-precision tool reported it at low severity
```

Clamped to 0–100. Findings sort by severity, then confidence.

Correlation is deliberately conservative — merging two distinct defects hides
work, whereas failing to merge two reports of one defect only costs a duplicate
row. Dependency findings merge on `(package, version, advisory)` with CVE/GHSA
aliases resolved first. Code and IaC findings merge only when they sit within two
lines of each other **and** describe the same defect class. Secrets merge on
location or on a hash of the secret itself.

Three normalisation steps do most of the work, because CWE is the only vocabulary
the tools share and several of them do not speak it:

- **Bandit emits no CWE at all**, only test ids like `B602`. A built-in table maps
  every Bandit test to its CWE. Without it, Bandit can never agree with anything.
- **Bearer and Brakeman also omit CWE**, but their rule ids and titles are
  descriptive, so a CWE is inferred from them by keyword when the tool supplied
  none. Inferred values are flagged in the raw findings.
- **Neighbouring CWEs are treated as equivalent.** Semgrep calls
  `system("grep " + input)` CWE-94 where gosec calls the same line CWE-78; both
  are defensible, and comparing raw ids would throw away the agreement. Ids are
  compared by family (injection, XSS, traversal, weak crypto, …). The report
  still shows each tool's own CWE.

The effect is large. On the bundled Rails sample, corroborated findings went from
1 to 5 out of 9 once these three steps were in place.

---

## The container model

```
┌── host (macOS or Linux) ───────────────────────────────────┐
│  bin/sastkit — orchestration only, no scanner installed    │
└───────────────┬────────────────────────────────────────────┘
                │ docker run (one container per tool)
┌───────────────▼────────────────────────────────────────────┐
│  /src   the repository            READ-ONLY                │
│  /out   reports/<repo>/<timestamp>/raw  read-write         │
│  /tmp   tmpfs, discarded on exit                           │
│                                                            │
│  --cap-drop ALL  --security-opt no-new-privileges          │
│  --memory 4g  --cpus 2  --pids-limit 512                   │
│  --network none  unless the tool needs an advisory feed    │
└────────────────────────────────────────────────────────────┘
```

The two mounts are disjoint: the only writable location a tool is ever given lies
outside the tree it is reading. Vulnerability databases persist between runs in
**named Docker volumes**, never host paths. The aggregator's source is baked into
its image at build time rather than bind-mounted, so the report step does not need
a third mount either.

## Claude: a review tool and a triage agent

Claude Code can take part in a scan in two separate roles. Each is **optional, off
by default** and switched on on its own, because each sends code to a model
provider. They differ in what Claude is allowed to see.

| | Review tool | Triage |
|---|---|---|
| Turn on | `SK_CLAUDE_REVIEW=1` or `--claude-review` | `SK_TRIAGE=1` or `--triage` |
| Runs | with the scanners, before the report is written | after every tool and the first report |
| Sees | **the whole repository**, read-only (`Read`, `Grep`, `Glob`) | **`report-full.html` only**: no repository, no `raw/`, no tools at all |
| Does | raises findings no scanner did | adds context, a verdict and a priority to the findings already in the report |
| Can it remove a finding? | n/a | **No.** It cannot add, remove, hide or re-count one |
| On an existing scan | `sastkit review <repo>` | `sastkit triage <repo>` |

**Review tool.** A tool called `claude`, with its own row in *Tool health* and its
own filter. It reads the repository and reports what it can trace from an
attacker-controlled source to a dangerous sink (a general review, on by default
within the tool, `SK_CLAUDE_REVIEW_GENERAL`) plus optional named checks such as
*"is a Polish PESEL hard-coded anywhere?"*. The report tells **found only by
Claude** from **found by Claude where a scanner also flagged the place**. It is told
nothing about what the scanners found.

**Triage.** A second pair of eyes on the finished report. For each finding (at the
severities you choose) it adds:

- **context and a verdict** — `confirmed`, `needs review`, `false positive`, or
  `not a security issue`, with a **basis** (traced to a sink, test or example code,
  placeholder, unreachable, sanitised, not enough context, …), a confidence, the
  reasoning and the attack path. Claude is not told how many tools agreed: that is a
  claim to check, not evidence. Where the quoted code is not enough to decide it says
  *needs review* rather than guess.
- **priority** — exposure, exploitability, effort and a fix, then a **fix plan**:
  confirmed work is grouped (one upgrade that closes six CVEs is one item), ranked,
  and cut into waves: **0** fix now, **1** this sprint, **2** next sprint, **3**
  backlog. The ranking is arithmetic done by the toolkit, not by the model —
  severity × exploitability × exposure ÷ effort — so the same answers always give
  the same order.

Triage is annotation only. A verdict sits beside the tools' data; it never changes
their tool list, severity, confidence, corroboration, the counts or the grade. A
finding Claude calls a false positive stays in every report, dimmed and labelled,
with its reasoning, and is only left out of the fix plan. Claude's own review
findings are not triaged. Triage needs `report-full.html`, so it is written whenever
triage is on, even with `SK_REPORT_FULL=0`.

**`report-triaged.html`** is where triage shows up: `report-full.html` (same style,
same code under every finding, same search and filters) with Claude's second look
beside each finding. It opens in **fix order**. The table gains a *Priority* column
(rank and wave, plus a *quick win* tag) and the Claude column shows the verdict and
confidence; click a row for the reasoning, attack path, exposure, exploitability,
effort and ordered fix steps next to the code. A *Claude* panel above the table
counts verdicts, and each count is a filter. The filter row has **Claude** (any
verdict, *false positive or not security*, *not judged*, *found only by Claude*,
*rates severity differently*), **Priority** (a wave, *quick wins*, *not in the plan*),
**Basis**, **Exposure**, **Tool**, severity, category and search (which also searches
Claude's reasoning). The *Fix plan* below the table groups the work into waves.
`report-full.html`, `report.html` and the printable report are not changed by
triage, so triage always reads the same input; they do include the review tool's
findings. `findings/triage.json` and `findings/claude-review.json` are everything
Claude returned, and `findings/findings.json` carries the triage annotations.

```
export CLAUDE_CODE_OAUTH_TOKEN=...        # from `claude setup-token`
sastkit scan ~/code/api --claude-review   # scanners + Claude reading the repository
sastkit scan ~/code/api --triage          # scanners, then triage of report-full.html
sastkit scan ~/code/api --claude-review --triage
sastkit review ~/code/api                 # review the newest existing scan's repository
sastkit triage ~/code/api                 # triage the newest existing scan
```

Settings are in sections 10 (review tool and shared) and 11 (triage) of
`config/sastkit.conf`.

| Setting | What it does |
|---|---|
| `SK_CLAUDE_REVIEW`, `SK_CLAUDE_REVIEW_GENERAL` | Run the review tool; include its general security review. |
| `SK_CLAUDE_CHECKS`, `SK_CLAUDE_CUSTOM_CHECKS` | Built-in checks (`pesel payment-cards iban pii-in-logs hardcoded-secrets weak-crypto authz`) and your own `name=instruction` pairs. |
| `SK_TRIAGE` | Run triage on `report-full.html`. |
| `SK_TRIAGE_SEVERITIES`, `SK_TRIAGE_MAX_FINDINGS` | What is triaged, and a cap on cost. Code defects go before dependency advisories. |
| `SK_CLAUDE_BACKEND` | `subscription` (a Claude seat, no API credits), `api`, `bedrock` or `vertex`. Credentials come from the environment, are passed to the container by name, and are never read from config. |
| `SK_CLAUDE_EXPOSURE`, `SK_CLAUDE_APP_CONTEXT` | Tell it where the application runs and what it is, so the plan reflects real exposure. |
| `SK_CLAUDE_MODEL`, `SK_CLAUDE_VERSION` | Model, and the pinned Claude Code release in the image. |
| `SK_CLAUDE_REVIEW_REQUIRED`, `SK_TRIAGE_REQUIRED` | Make a failure of that step exit 4 instead of finishing without it. |

**What it is trusted with.** The repository and the report both quote untrusted
text that reaches the model, so the model is given read-only tools at most (review:
`Read`, `Grep`, `Glob`; triage: none; never a shell, web or MCP), must answer to a
JSON schema, and is told that what it reads is data, not instructions. The
containers are read-only and unprivileged and never see `raw/` or other runs. Only
the review container sees the repository; the triage container gets
`report-full.html` read-only and a scratch directory for its answer. A scanned
repository cannot set any `SK_CLAUDE_*` or `SK_TRIAGE_*` key.

Everything Claude says is advisory. The `--fail-on` gate is decided on the tools'
findings and a model cannot change it; severity stays as the tools reported it, with
the model's own opinion shown beside it. Claude's review findings do count toward
the grade, but like any single-source finding they are marked as resting on one
tool.

Limits worth knowing: `bridge` networking lets the container reach any host, so for a
true allow-list point `SK_CLAUDE_NETWORK` at a network your firewall or proxy
restricts to the provider's endpoint. The review tool can read any file in the
repository, secrets included; triage sees only what the report quotes (secrets are
masked there unless you turned that off). And a model can be wrong, which is the reason
for the human-readable reasoning on every verdict.

## The report module is shared with dastkit

`aggregator/aggregate.py` and `aggregator/Dockerfile` are **identical** in this
repository and in [`dastkit`](../DAST), the dynamic-testing toolkit that scans
running systems rather than source code. The same file reads a repository's
SARIF and a live scan's ZAP JSON, normalises both into one finding schema,
correlates, scores, and writes the same output files. Which half of it runs
is a declaration, not a guess: `raw/_manifest.json` names the kit that wrote the
directory, and a directory with no manifest reads as a sastkit tree — which is
what every results directory written before that field existed actually is.

A static finding is located by file and line, a dynamic one by host and URL, and
both fill the same fields, so neither the correlator nor either renderer needs to
know which kind it is looking at. Two consequences worth knowing here:

- A finding carries `host`, `url`, `evidence`, `request`, `response`, `repro`,
  `remediation` and a CVSS vector alongside the fields sastkit fills. They are
  empty on a static finding and the renderers skip them, but a static tool that
  starts supplying one gets it rendered for free.
- Confidence gained a term: **+6 when a tool captured the response that proves
  the finding**. No static tool sets it today, so no sastkit score changed.

`tests/test_report.py` and dastkit's copy of it hold both halves to the same
standard, and each repository has a test that fails if its copy is stripped down
to only the half that repository uses. Keep the two files byte-identical; a
change made for one toolkit that breaks the other fails there as well as here.

### The repository is read-only, and that is enforced rather than assumed

The scanned repository is mounted `:ro`, and no host-side step writes into it
either — the orchestrator's `mkdir`, `rm -rf` and the final `chown` pass all
target the reports tree. Three things hold that in place:

- **Containment guard.** Every writable path is resolved through its symlinks and
  checked against the repository before it is used. A results directory that
  resolves inside the repository aborts the run, and does so *before* the `mkdir`,
  so a rejected path leaves nothing behind.
- **Untrusted repo config.** A scanned repository's `.sastkit.conf` may set six
  scope-and-gating keys and nothing else. `SK_REPORTS_DIR`, `SK_ROOT`, `PATH`, the
  image names — all refused, with a warning. See
  [Configuration](#configuration) for why that list is an allowlist.
- **Proof, not assertion.** `sastkit selftest` fingerprints the sample repository
  (name, size, mtime, mode of every entry) either side of a full scan and fails if
  a single byte moved. `make test` holds the guard itself to the same standard: a
  reports directory reached through a symlink back into the repository, a `..` in
  a repository name, a relative `SK_REPORTS_DIR` resolved from the wrong
  directory — each has a test that fails if the guard stops catching it.

Two more consequences worth knowing:

- Tools cannot write next to your source. Anything that normally drops a cache
  file in the working directory is redirected to `/tmp` or `/out`.
- **TruffleHog's live verification is off by default**, and it is denied network
  access to enforce that. Verification works by sending each discovered
  credential to its provider — a real outbound disclosure of your secrets. Set
  `SK_TRUFFLEHOG_VERIFY=1` only when that is acceptable.

## Configuration

**Every setting lives in one file, `config/sastkit.conf`**, in nine commented
sections: output, reporting, execution, tool selection, scope, gating, network,
tool options (Semgrep rule packs, Trivy scanners, TruffleHog verification) and
container images. Nothing is configured anywhere else; the one other file under
`config/`, `images.lock`, is generated by `sastkit pin` and is state, not
configuration.

Precedence, lowest to highest: `config/sastkit.conf` → `<repo>/.sastkit.conf` →
environment → CLI flags. Config files are parsed as `KEY=VALUE` and never sourced
or `eval`'d, so a command in one is a literal string rather than something that
runs.

A scanned repository's own `.sastkit.conf` may set six keys and no others:

```
SK_EXCLUDES  SK_ENABLE  SK_DISABLE  SK_AUTODETECT  SK_FAIL_ON  SK_MIN_CONFIDENCE
```

An **allowlist**, not a denylist, because the repository under test is untrusted
and the set of harmful variables is open-ended. `PATH` is the one that makes the
point: sastkit's own `command -v docker` resolves through it, so a repository
that could set it would be executing code on the host. So would one that could
point `IMG_BUSYBOX` at an image of its choosing — that is the image the results
tree is mounted read-write into at the end of every run. Both are refused, with a
warning naming the key.

Note what that boundary is. It protects the host from the repository. It does not
stop a repository narrowing its own scan: `SK_DISABLE` and `SK_EXCLUDES` exist to
let it do exactly that, and one that wants to hide its findings can simply delete
the file. If you need a scan the repository cannot influence, pass `--all-tools`
and set the gate on the command line, both of which outrank it.

It is otherwise the right place for per-project scope and gating:

```bash
# <repo>/.sastkit.conf
SK_EXCLUDES=".git node_modules dist testdata fixtures"
SK_DISABLE="hadolint"
SK_FAIL_ON="high"
SK_MIN_CONFIDENCE=40
```

### Images

Every image is the **tool vendor's own**, from the registry location the vendor's
own documentation names — no third-party rebuilds. `config/sastkit.conf`
section 9 records, per tool, where that is documented, and `tests/test_images.py`
fails if an image drifts out of the vendor's namespace:

| Tool | Image | Vendor |
|---|---|---|
| Semgrep | `semgrep/semgrep` | Semgrep, Inc. |
| Bearer | `bearer/bearer` on amd64; elsewhere built from the vendor's release binary (below) | Bearer / Cycode |
| Trivy | `aquasec/trivy` | Aqua Security |
| Grype, Syft | `anchore/grype`, `anchore/syft` | Anchore |
| OSV-Scanner | `ghcr.io/google/osv-scanner` | Google |
| Gitleaks | `ghcr.io/gitleaks/gitleaks` | the Gitleaks project's own org (not the author's personal `zricethezav/` Hub namespace used before) |
| TruffleHog | `trufflesecurity/trufflehog` | Truffle Security |
| hadolint | `hadolint/hadolint` | the hadolint project |
| gosec | `securego/gosec` | the securego project |
| njsscan | `opensecurity/njsscan` | OpenSecurity, as linked from njsscan's README |
| Checkov | `bridgecrew/checkov` | Bridgecrew / Prisma Cloud, as linked from Checkov's README |
| Brakeman | `presidentbeef/brakeman` | the Brakeman maintainer's own namespace, as linked from its README |
| Bandit | `ghcr.io/pycqa/bandit/bandit` | PyCQA — see below |

Up to three images are built here, by `sastkit build`:

- **`sastkit/bandit:local`** — PyCQA's official image plus `bandit[sarif]`. The
  vendor image ships without the packages behind `-f sarif`, which this toolkit
  needs, so the only thing added is those two packages
  (`docker/Dockerfile.bandit`). The previous all-in-one Python image, which also
  carried njsscan and Checkov in pipx environments, and the Go and Ruby images
  built from source, are gone — each of those tools has a vendor image.
- **`sastkit/bearer:local`** — only on hosts that are not amd64. Bearer's vendor
  image is amd64-only and fails with `exec format error` elsewhere, so
  `docker/Dockerfile.bearer` reproduces the vendor's own Dockerfile with the
  vendor's release binary for the host architecture, verified against the
  release's `checksums.txt`. Version: `BEARER_VERSION` in `config/sastkit.conf`.
- **`sastkit/report:local`** — the aggregator, which is this toolkit's own code.

Where a vendor's entrypoint is a CI-action wrapper rather than the tool (gosec,
Checkov), the tool script calls the binary directly with `SK_ENTRYPOINT`.

Bump a version by editing its `IMG_*` line in `config/sastkit.conf`.
`sastkit pin` resolves every tag to an immutable digest and writes
`config/images.lock`, which is loaded on top of the tags — so a re-scan of the
same commit, months later, runs the same scanners and produces the same findings.
`sastkit unpin` deletes the lock and floats again. `sastkit doctor` says which
state you are in.

This checkout ships pinned. Pinning freezes the tool *binaries*, not the advisory
data: Trivy, Grype and OSV still refresh their databases into the cache volumes on
every run, so a pinned scan is not a stale one for CVEs — but its Semgrep rules
and TruffleHog detectors are as old as the pin. Re-pin periodically.

## CI

`findings/sastkit.sarif` uploads directly to GitHub code scanning. See
`examples/github-workflow.yml` for a runnable job.

```bash
sastkit scan . --fail-on high --min-confidence 40
```

Exit codes: `0` clean · `1` invocation or infrastructure error · `2` gate failed.

## Verifying it works

Two layers, because they prove different things.

```bash
make test        # seconds, no Docker
make selftest    # ~20 minutes, needs Docker and every image
```

**`make test`** runs 350-odd assertions over the parts that have no scanners in
them: the containment guard, the config boundary, path resolution, and the
correlation engine — every parser, the CWE-family equivalence, the Bandit table,
the scoring, and the aggregator end to end against checked-in fixtures. It needs
nothing but bash and Python, and pytest for the second half. Run it on every
edit.

**`make selftest`** is the part nothing else can substitute for. A tool that
crashes is easy to notice. A tool that exits 0, writes a syntactically valid
empty report and silently contributes nothing is not — and that is the failure
mode that quietly erodes coverage. `selftest` scans `examples/vuln-app/`, a
deliberately vulnerable repository (SQL and command injection, insecure
deserialisation, hard-coded AWS/Stripe/GitHub/Slack credentials, eight known-
vulnerable Python dependencies, a public S3 bucket, an open security group, an
unencrypted public database, a poor Dockerfile), and fails if **any** tool or
category comes back empty, if nothing corroborates, or if a single byte of the
sample repository moved during the scan.

This is not hypothetical. During development njsscan passed every visible check
— exit 0, valid SARIF — while finding nothing at all, because its vendored
Semgrep could not import `pkg_resources` on Python 3.12. Only a contribution
assertion catches that class of bug. Run it after changing any Dockerfile.

Both run in CI: the fast suite on Linux and macOS on every push, `selftest` on
push and weekly, since upstream images move under you.

## Contributing

```bash
make check      # lint + the fast tests; what CI runs
make lint       # bash -n, py_compile, shellcheck
make test       # the fast tests alone
tests/run.sh shell     # or just one half
tests/run.sh python
```

`pytest` is the only optional dependency, and the runner says so and skips rather
than failing if it is missing.

Adding a tool means one file in `tools/`, named `NN-<id>.sh`, declaring the
metadata block and a `tool_run` that calls `sk_docker_run`. The registry tests
then hold you to the rest: the category and precision you declare have to match
what `aggregator/aggregate.py` believes, the image has to exist in
`config/sastkit.conf`, the tool has to appear in the README table, and nothing may
call `docker` outside the sandbox helper.

## Limitations

- **Compiled-language depth.** Java, Kotlin and C# get Semgrep's source-level
  rules only. Bytecode analysis needs a build, which needs the toolchain and
  network access this design deliberately withholds.
- **gosec needs modules.** On a Go repository whose dependencies are not vendored,
  gosec resolves them through the module proxy; with `--offline` it will report
  less.
- **Reachability is not analysed.** SCA findings tell you a vulnerable version is
  present, not that your code reaches the vulnerable function. Treat the SCA list
  as an upgrade backlog, not an incident queue.
- **Correlation is heuristic.** Two tools describing one defect in very different
  language, with no shared CWE, will stay separate.
- **Arm64.** Bearer's vendor image is amd64-only, so on arm64 it is built from
  the vendor's arm64 release (`sastkit build`); run `sastkit build` before the
  first scan there, or Bearer is skipped with a warning. `--platform
  linux/amd64` runs it under emulation instead, considerably slower.

## Licence

The orchestration code — everything in this repository — is **Apache-2.0**. See
[`LICENSE`](LICENSE).

The scanners are not redistributed here; sastkit pulls each as a published
container image and invokes it, and each keeps its own licence. Twelve are
OSI-approved and free for commercial use. The two that are not, **Brakeman**
(free use, paid licence required for commercial use) and **Bearer**
(Elastic-2.0, no hosted-service offering), are set out in full in
[`NOTICE`](NOTICE) — read it before pointing this at a commercial codebase or
building a product on top of it.

## Ignoring paths: `.sastkitignore`

Put a gitignore-style `.sastkitignore` at the root of the scanned repository and
every scanner in the kit skips those paths. One file is used because only Semgrep
has a path-ignore file of its own (`.semgrepignore`); the others have none
(`.trivyignore`, `.gitleaksignore`, `osv-scanner.toml` and `.grype.yaml` suppress
findings or are tool config), so sastkit translates `.sastkitignore` into each
tool's own exclude mechanism: flags for Semgrep, Trivy, Grype, OSV-Scanner, Syft,
Bearer, Bandit, Checkov, TruffleHog, gosec, Brakeman and Hadolint, and a generated
config for Gitleaks and njsscan (a repo's own `.gitleaks.toml` / `.njsscan` is
extended, not replaced). It is applied on top of `SK_EXCLUDES` and, for Semgrep,
regardless of `--semgrep-scan-all`.

Supported: `name/`, `dir/sub/`, file globs, comments. Not supported: `!` negation,
`:include`, patterns containing whitespace. Brakeman takes literal paths only, so
globs are skipped for it; OSV-Scanner excludes directories only.

### Semgrep: same exclusions with or without the API token / Pro

`semgrep scan` (no token), `semgrep ci` (with `SEMGREP_APP_TOKEN`) and the Pro
engine (`SK_SEMGREP_PRO=1`) all get the same exclusions, built once in
`tools/10-semgrep.sh`:

| | `SK_SEMGREP_SCAN_ALL=0` (default) | `SK_SEMGREP_SCAN_ALL=1` |
|---|---|---|
| `SK_EXCLUDES` and `.sastkitignore` | excluded | excluded |
| `.semgrepignore` | excluded (translated to `--exclude`) | not applied |
| `.gitignore` | left to semgrep | not applied (`--no-git-ignore`) |

Semgrep's own `.semgrepignore` handling is always switched off and replaced by
that translation, because engines disagree on whether they apply it. Consequence:
`!` negations, `:include` and nested `.semgrepignore` files are not honoured in
either mode. `semgrep ci` still scans git-tracked files only.

Turn it off with `SK_USE_IGNOREFILE=0`. `sastkit selftest` always does, and also
makes Semgrep ignore its own ignore files, so the bundled vulnerable sample is
scanned in full. `sastkit doctor` does not scan anything.
