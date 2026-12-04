# dastkit

A DAST toolkit driven from macOS or Linux, executed entirely in containers.

Twenty tools are run against a *live* target — a host, a domain or an API —
across four scope groups (web, email, DNS, and TLS / post-quantum). The web,
email and DNS groups are each covered by at least two independent tools, findings
that describe the same defect at the
same place are **correlated across tools** and scored by how many of them agree,
and the result is a report set built by the same module sastkit uses: an
interactive HTML report, a paginated printable edition, SARIF, JSON and a
Markdown summary. Nothing is installed on the host beyond Docker.

`dastkit` is the dynamic-testing half of a pair. [`sastkit`](../SAST) reads
source code at rest; this reads running systems over the network. They share an
operating model — one entrypoint, one file per tool, every tool in a container,
one report at the end — and, since this version, they share the report module
itself, byte for byte.

---

## Why more than one tool

A single scanner against a live target is a single opinion, formed through one
network path, one user agent and one set of signatures. Running several and
concatenating the output just produces a longer list. The value is in the
overlap:

- **A finding two independent tools agree on is very likely real.** It scores
  higher and sorts first. ZAP calling something SQL injection at `/search` and
  Nuclei calling it CWE-89 at `/search?id=1` is one finding, and the report says
  so.
- **A finding only one low-precision tool reports is where the false positives
  live.** It is kept — dynamic evidence is cheap to re-check by hand — but
  pushed down the queue, and `--min-confidence` can suppress it entirely.
- **Coverage is asymmetric.** ZAP crawls and actively probes; Nuclei matches
  thousands of community templates; Nikto knows a decade of stale server paths;
  WhatWeb fingerprints; wafw00f tells you whether something in front of the app
  has been quietly eating the other four tools' requests. That last one changes
  how you read everything else, and the report says so on the finding itself.
- **A tool that failed is reported as failed.** Every task's outcome is in the
  report's tool-health table, and a failed tool puts a banner at the top of both
  editions. A scanner that silently contributed nothing is the most dangerous
  failure mode a pipeline like this has, so it is never hidden — and
  `bin/dastkit selftest` exists to catch it before an engagement does.

## Scope groups and tools

| Tool | id | Scope | Planned | What only it contributes |
|---|---|---|---|---|
| [Nmap](https://nmap.org) | `probe` | probe | per host | The open-port map every other task is planned from |
| [OWASP ZAP](https://www.zaproxy.org) | `zap` | web | per host | Spider plus active scan — the only tool that crawls the app and then attacks it |
| [Nuclei](https://github.com/projectdiscovery/nuclei) | `nuclei` | web | per host | Thousands of community templates: exposures, misconfiguration, known CVEs |
| [Nikto](https://github.com/sullo/nikto) | `nikto` | web | per host | The long tail of stale files, default paths and dangerous methods |
| [WhatWeb](https://github.com/urbanadventurer/WhatWeb) | `whatweb` | web | per host | Technology and version fingerprints that give the other findings context |
| [wafw00f](https://github.com/EnableSecurity/wafw00f) | `wafw00f` | web | per host | Whether a WAF or CDN is in the path — i.e. how far to trust the other results |
| OWASP ZAP (API scan) | `zap-api` | web | with `--api-spec` | Endpoint-by-endpoint testing from an OpenAPI spec, not from crawling |
| [Nmap NSE](https://nmap.org/nsedoc/) (mail) | `nmap-mail` | email | per host | `smtp-open-relay` and `smtp-enum-users` — checks that need a protocol dialogue |
| [testssl.sh](https://testssl.sh) | `testssl` | email | per host | Full TLS audit per mail service: protocols, ciphers, certificate, known flaws |
| mailenum (bundled) | `mailenum` | email | per host | Comparative SMTP `VRFY`/`EXPN`, IMAP and POP3 enumeration against a control account |
| [swaks](https://github.com/jetmore/swaks) | `swaks` | email | per host | The advertised ESMTP capabilities and AUTH mechanisms, negotiated live |
| [checkdmarc](https://github.com/domainaware/checkdmarc) | `checkdmarc` | email | per domain | SPF / DMARC / MTA-STS / TLS-RPT / DNSSEC posture for the domain |
| [dnsrecon](https://github.com/darkoperator/dnsrecon) | `dnsrecon` | dns | per domain | `std`, `axfr`, `srv` and brute force, one task each |
| [subfinder](https://github.com/projectdiscovery/subfinder) | `subfinder` | dns | per domain | Passive subdomain discovery across many public sources |
| [theHarvester](https://github.com/laramies/theHarvester) | `theharvester` | dns | per domain | OSINT: certificate transparency, passive DNS, public datasets |
| [Nmap NSE](https://nmap.org/nsedoc/) (dns) | `nmap-dns` | dns | per domain | A third, independent opinion on AXFR, recursion and SRV records |
| [dnsx](https://github.com/projectdiscovery/dnsx) | `dnsx` | dns | per domain | Fast, rate-limited validation of the record set |
| [dnstwist](https://github.com/elceef/dnstwist) | `dnstwist` | dns | per domain | Registered look-alike domains — the infrastructure phishing runs from |
| tlspqc (bundled, OpenSSL 3.5) | `tlspqc` | tls | per host | Whether the key exchange is **post-quantum** (hybrid ML-KEM such as X25519MLKEM768), plus TLS versions and certificate, on every TLS port — https, smtps/imaps/pops and STARTTLS mail |
| reverse DNS | `reverse` | dns | address, no domain | A PTR lookup, so "dns scope, IP target" is not an empty section |

Every one of them is open source and free for commercial use. `./bin/dastkit
tools` prints this table from the registry itself, so it cannot go stale.

---

## Install

Requires bash and Docker (Desktop, Colima, Rancher or plain Engine) and roughly
6 GB of disk. Nothing else — no Python, no Perl, no Ruby, no scanner on the
host. macOS and Linux; the host code is written for bash 3.2, the version macOS
still ships.

```bash
git clone <this repo> dastkit && cd dastkit
./bin/dastkit init      # build the local images, pull the public ones, verify each
./bin/dastkit doctor    # check the host, the images and the tool registry
```

`init` builds six images from `templates/` and `report/`, pulls four more, and
then runs every one of them once to print its version — so a broken image is
caught before a scan depends on it. Expect the first run to take 10–20 minutes:
nmap is compiled from the official upstream tarball, and testssl.sh, Nikto,
WhatWeb, wafw00f and swaks are each installed from their author's own repository
or release rather than from a distro repackage. Each `templates/*/Dockerfile`
records the source policy and the pinned version. Re-running `init` is cheap and
safe — it is how you rebuild after editing a Dockerfile.

Optionally put it on your PATH:

```bash
ln -s "$PWD/bin/dastkit" /usr/local/bin/dastkit
```

### Before you scan anything

DAST sends real traffic to a real system. Nikto, ZAP's active scan and the mail
tasks are visible in the target's logs, will trip its IDS, and — with ZAP in
particular — can create data. **Have written authorisation for the target before
you start**, and keep the scan id: it names the directory holding every raw byte
the tools produced, which is the evidence trail for what you actually did.

The kit is built to test, not to exploit. swaks always stops at `--quit-after
AUTH`, so no message is ever sent; `mailenum` compares responses against a
guaranteed-invalid control account rather than attempting logins; `dnstwist`
queries the look-alike domains, not the client's servers. Where a tool could go
further, the shipped configuration does not.

---

## Use

```bash
./bin/dastkit scan example.com
```

That is the whole normal workflow. It is interactive by design, and walks
through four decisions:

1. **Scope.** Which of `web`, `email`, `dns`, `tls` to run (several allowed).
2. **Recon.** For a domain target, it offers to run passive discovery first
   (subfinder + theHarvester + dnsrecon) and shows what it found.
3. **Widening.** If recon found subdomains, whether to pull them into the scan.
4. **The plan.** Every task it is about to run — id, scope, tool, host — before
   a single container starts.

Answering the last prompt with `n` deletes the scan directory and starts
nothing.

Non-interactive, for a scheduled run:

```bash
./bin/dastkit scan example.com --auto                     # scope=web,email,dns,tls, no recon
./bin/dastkit scan example.com --scope web,email
./bin/dastkit scan example.com --scope tls                # TLS / post-quantum check only
./bin/dastkit scan 203.0.113.10 --scope web,dns --domain example.com
./bin/dastkit scan api.example.com --scope web --api-spec openapi.json
./bin/dastkit scan example.com --hosts "www.example.com mail.example.com"
./bin/dastkit scan example.com --auto --fail-on high --min-confidence 40
./bin/dastkit scan example.com --scope web --throttle   # WAF-friendly: see below
```

Recon on its own, when you want to decide the scope yourself:

```bash
./bin/dastkit recon example.com
```

It prints the discovered hosts, writes them to `reports/<target>/latest/hosts.txt`,
and hands you the exact `scan --hosts "..."` command to run next.

### Long scans: pause, resume, watch

A full scan of several hosts is measured in hours, mostly in ZAP and Nikto. The
runner is a resumable task queue, so it does not have to be one sitting:

```bash
./bin/dastkit list                 # every scan, with progress and PAUSED flags
./bin/dastkit status               # the latest scan: metadata, task table, last log tail
./bin/dastkit status example-com/20260909T101500Z
./bin/dastkit pause                # stop after the current task
./bin/dastkit resume               # pick up where it stopped
```

`pause` sets a flag the runner checks between tasks *and* while polling a
running container, so a long ZAP task stops within seconds rather than at the
end of its half-hour timeout. `Ctrl+C` in the scan's own terminal does the same
immediately: the container is stopped, the interrupted task is put back to
`pending`, and the scan is left resumable. Nothing is lost either way — a task
is only marked `done` once its output has been copied out of the container.

### Throttling: getting a scan past a WAF

A WAF/IPS in front of a target almost always blocks on request rate or burst
pattern, not on payload — so the surest way to let a scan finish instead of
getting cut off (or silently null-routed) partway through is to slow it down.

```bash
./bin/dastkit scan example.com --scope web --throttle
```

`--throttle` (same as setting `THROTTLE="1"` in `config/dastkit.conf`, if you
want it on by default) pins every rate/delay knob to a conservative fixed
value for the whole scan, in `apply_throttle_profile()` in `bin/dastkit`:

| Knob | What it paces |
|---|---|
| `TASK_DELAY` | Gap between every task in the queue, any scope — the scan's own overall burst rate |
| `WEB_TARGET_DELAY` | Gap between per-URL runs inside one web tool's task (zap/nikto/whatweb/wafw00f loop over each discovered URL) |
| `ZAP_THREADS_PER_HOST`, `ZAP_DELAY_MS` | Threads and per-request delay in ZAP's own active scanner |
| `NUCLEI_CONCURRENCY`, `NUCLEI_RATE_LIMIT` | Concurrent templates and requests/second |
| `NIKTO_PAUSE`, `WHATWEB_AGGRESSION`, `WHATWEB_WAIT` | Delay between Nikto's tests; WhatWeb's aggression and per-request wait |
| `DNSX_RATELIMIT`, `CHECKDMARC_WAIT` | DNS query rate (dns scope) and delay between checkdmarc's lookups (email scope) |

Every one of these is also a normal config value (`config/dastkit.conf` for
`TASK_DELAY`/`WEB_TARGET_DELAY`, the tool's own file under `config/web/` for
the rest) — set it directly for finer control than the `--throttle` preset
gives you, without touching the others. `--throttle` is a blunt, scan-wide
switch for when you just want it to get through.

Slower is not a guarantee: fingerprinting, payload shape and IP reputation can
still trip a WAF regardless of pace. `wafw00f` (see `config/web/wafw00f.conf`)
runs first for exactly this reason — its report on what is in front of the
target is the context for reading every other web finding, including a
suspiciously empty one.

### Reports

```bash
./bin/dastkit report               # re-render the latest scan
./bin/dastkit report example-com/20260909T101500Z
open reports/example-com/20260909T101500Z/report.html
```

`report` re-parses the raw tool output and rebuilds the whole set. It touches no
target, so it is safe to run repeatedly — and it is what you run after editing
`report/aggregate.py`.

### Housekeeping

```bash
./bin/dastkit tools                # the registry: every tool and how it is planned
./bin/dastkit doctor               # host, images, registry, wordlists, pin state
./bin/dastkit config               # print every configuration file, annotated
./bin/dastkit pin / unpin          # freeze the pulled images to digests, or float again
./bin/dastkit selftest             # prove every web tool still finds things
./bin/dastkit clean                # remove leftover dastkit containers
./bin/dastkit clean <run> --all   # containers AND that scan's data and report
```

`clean` without `--all` never deletes evidence.

Exit codes: `0` clean · `1` invocation or infrastructure error · `2` the
`--fail-on` gate tripped · `10` the scan was left paused.

---

## Output

Everything dastkit produces lives inside `reports/` — scan state, raw tool
output and reports alike. Nothing is written anywhere else on the host.

```
reports/<target>/<UTC timestamp>/   # one run: recon and scan phases, one report set
├── meta.env                   # target, domain, hosts, scope, timestamps
├── tasks.tsv                  # the task queue and each task's outcome
├── paused                     # present only while the scan is paused
├── raw/                       # every tool's untouched native output
│   └── _manifest.json         # what the aggregator reads to know which kit wrote this
├── report.html                # interactive — search, sort, filter, expand
├── report-printable.html      # the same findings as a paged white document
├── report-full.html           # interactive, with each finding's evidence laid out in full
├── report-triaged.html        # only after Claude triage: report-full.html + verdicts and a fix plan
└── findings/
    ├── summary.md             # a Markdown table for a ticket or a PR comment
    ├── findings.json          # correlated findings plus summary statistics
    ├── summary.json           # the statistics alone
    ├── dastkit.sarif          # correlated findings as SARIF
    └── claude-review.json, triage.json   # only when Claude took part

reports/<target>/latest        # symlink to the newest run
```

This is the same layout sastkit uses. When a scan starts with domain recon, the
recon phase runs inside the same folder and the run gets a single report
covering both. `dastkit recon` on its own makes a run of its own.

A run is addressed by `<target>` (its newest run), `<target>/<timestamp>`, or
the id printed in hints, `<target>-<timestamp>`; with nothing given, commands
use the most recent run. `reports/` is in `.gitignore`; only code,
configuration and wordlists are tracked.

### Two editions of the same report

`report.html` is for reading on a screen. It has a search box, sortable columns,
severity and category filters, a "2+ tools only" filter, and rows that expand
into the full detail. None of that state is persisted — no `localStorage`, no
cookie, nothing in the URL — so a reload returns the page to the view everybody
else sees, and a link to the file means one thing rather than several.

`report-printable.html` is for paper and for PDF export. It is a separate
rendering rather than a print stylesheet over the first one, because on paper a
filter that cannot be changed silently hides evidence and a collapsed row prints
as nothing at all. It carries no `<script>`, no form control and nothing hidden:
white background, every finding laid out in full and numbered (`C-01`, `H-14`) so
a printed copy can be cited, CSS paging that keeps a finding off a page break,
and — in print only — the full address printed beside every reference link. The
evidence is on the page, not behind a link, because a printed report is often
the only artefact that outlives the engagement.

```bash
chrome --headless --no-pdf-header-footer \
  --print-to-pdf=scan.pdf reports/<target>/latest/report-printable.html
```

### What a finding carries

| | |
|---|---|
| Severity | The source tool's own grade, normalised. Where a tool grades nothing — Nikto, nmap NSE, an SMTP transcript — the reading is done by one named function per tool, so the judgement is in a visible place |
| CVSS | The base score computed from the tool's own v3.x vector using the published formula. No score is invented for a finding that arrived without a vector |
| Confidence | 0–100, from severity, corroboration, tool precision and evidence — see below |
| Location | The host, and the exact URL or service that was tested |
| Evidence | The matched location, the extracted values, the full request and response where the tool captured them, and the command that reproduces it |
| Identity | CVE and CWE where the tool supplied them |
| Remediation | The tool's own text where it has one; otherwise a fixed table keyed on the rule id |
| References | Primary sources only — see below |

### How a finding is scored

```
confidence = severity base (5–45)
           + corroboration bonus (15 per additional independent tool, max 30)
           + mean tool precision (0–15)
           + 8   if a fix or fixed version is known
           + 10  if a secret was verified live
           + 6   if the tool captured the response that proves it
           + 5   if a CVE is attached
           − 12  if a single low-precision tool reported it at low severity
```

Clamped to 0–100. Findings sort by severity, then confidence. It is not a CVSS
score and does not replace one; where both exist, both are shown.

Tool precision is declared in two places — `tools/NN-<id>.sh` and
`report/aggregate.py` — and a test fails if they disagree, because a silent
mismatch mis-scores every one of that tool's findings for ever. The values run
from **checkdmarc, testssl.sh and tlspqc at 90**, which observe rather than infer, down
to **Nikto at 45**, whose corpus is a decade of paths that used to exist
somewhere.

Correlation is deliberately conservative — merging two distinct defects hides
work, whereas failing to merge two reports of one defect only costs a duplicate
row. Two dynamic findings merge when they are in the same scope, at the same
place, and describe the same defect class. "The same place" means a location key
that reduces the several ways tools spell one endpoint (`https://h/a?id=1`,
`http://h/a`, `h:443/a`) to one string. "The same defect class" compares CWEs by
family, so Semgrep's CWE-94 and gosec's CWE-78 for one shell call — or ZAP's and
Nuclei's different words for one injection — still meet. Two findings from the
same tool never merge, and a shared CVE on one host merges regardless of path.

### Where a finding points you

Every finding links to primary sources, in both editions and in `findings.json`:

| Kind | Source |
|---|---|
| `cve` | The CVE Program record at [cve.org](https://www.cve.org) and the NVD entry |
| `advisory` | The [GitHub Advisory Database](https://github.com/advisories) |
| `cwe` | [MITRE's CWE](https://cwe.mitre.org) definition of the weakness class |
| `guidance` | How to fix this class: the [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org), or — for SPF, DMARC, MTA-STS, TLS-RPT and DNSSEC — the RFC that defines it, at the [IETF datatracker](https://datatracker.ietf.org) |
| `tool` | Whatever the scanner itself linked to, passed through and labelled with its host |

Identifier and RFC links are built around identifiers the tools reported or a
fixed table, so a wrong id lands on a registry page saying so rather than on a
wrong answer. Guidance links are never generated from a slug, and a test asserts
that no link the kit *chooses* points anywhere but the hosts above.

---

## Report editions, filtering and Claude

These work exactly as in sastkit (same engine, same look).

**Editions.** `report.html` (everyday), `report-printable.html` (paginated, for
print/PDF) and `report-full.html` (interactive, with each finding's request,
response, reproduction command and matched strings laid out in numbered lines,
matched response lines highlighted, searchable). The full edition quotes what the
target returned, so cookies, `Authorization` and API-key headers are masked
(`DK_REPORT_REDACT_SECRETS=0` / `--no-redact` to disable) — still treat it like a credential.
`--no-full-report` skips it.

**Filtering.** `scan --severity critical,high` / `report <id> --severity critical,high`
(or `DK_REPORT_SEVERITIES`) reports only those severities; every edition states how
many findings it left out, and `--fail-on` still sees all of them. In the HTML:
severity chips (including Info), category, tool, "2+ scanners only", free-text
search, expand/collapse all, reset, and click an Agreement row to list its findings.

**Claude (optional, off by default)** — two separate roles, each sends data to the model provider:

| Role | Flag / command | Reads | Result |
|---|---|---|---|
| Review tool | `--claude-review`, `dastkit review <id>` | the scan's raw tool output, read-only (Read/Grep/Glob, no network, no probes) | extra findings from a tool named `claude` — the general review plus named checks (`pii-in-responses`, `secrets-in-responses`, `info-disclosure`, `takeover`, `mail-auth`, `tls`, `authz`) and your own `DK_CLAUDE_CUSTOM_CHECKS` |
| Triage | `--triage`, `dastkit triage <id>` | `report-full.html` only, no tools | per-finding verdict (confirmed / needs review / false positive / not a security issue), basis, exposure, exploitability, effort, fix steps, and a ranked fix plan in waves → `report-triaged.html` |

Claude only annotates: it never adds, removes, hides or re-counts a finding, never
changes the tools' severity, and never affects the `--fail-on` gate. Responses
from the target are untrusted text; the prompts say so, the model has no network
or write access, and answers must satisfy a JSON schema. Credentials come from the
environment (`CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`, Bedrock or Vertex
variables) — never from config. All settings are in `config/dastkit.conf`
(`DK_CLAUDE_*`, `DK_TRIAGE_*`).

---

## The container model

```
┌── host (macOS or Linux) ────────────────────────────────────┐
│  bin/dastkit — orchestration only, no scanner installed  │
└───────────────┬─────────────────────────────────────────────┘
                │ docker run -d (one container per task, sequential)
┌───────────────▼─────────────────────────────────────────────┐
│  --cap-drop ALL  --security-opt no-new-privileges           │
│  --memory 2g  --cpus 2  --pids-limit 512                    │
│  networking present: reaching the target is the job         │
│                                                             │
│  the tool writes its output inside the container (/tmp/…)   │
│  the runner polls: pause flag? timeout? still running?      │
│  on exit: docker logs → raw/<tool>-<host>.log               │
│           docker cp   → raw/<tool>-<host>.<ext>             │
│           docker rm                                         │
└─────────────────────────────────────────────────────────────┘
```

Containers are started detached and polled every three seconds rather than run
in the foreground, and that is what makes the pause/resume model work: the
poller can see the pause flag appear, stop the container cleanly and requeue the
task. It is also why a timeout is enforced by the runner rather than by
`timeout(1)`, which macOS does not ship.

Output is retrieved with `docker cp` from the stopped container instead of
through a writable bind mount, so most tasks mount nothing at all. The
exceptions are narrow and deliberate: a read-only mount for a wordlist, DNS
input list or OpenAPI spec, and one read-write work directory for ZAP, whose
`zap-full-scan.py` will only write its reports into a mounted `/zap/wrk`. That
directory is per-scan and is deleted once the reports are in `raw/`.

**What the profile is and is not.** dastkit's risk is outbound — the target is a
third party, not untrusted input — so unlike sastkit these flags are not a
containment boundary. They are there so that a scanner which leaks, forks or
wedges takes down its own container and nothing else, and so that a tampered
tool image cannot reach the host from a scan that runs unattended for hours. A
tool that genuinely needs more room asks by name (`tool_memory` in its registry
file; ZAP is a JVM and asks for 4g) and nothing else moves.
`tests/shell/test_container.sh` asserts every flag against a stubbed `docker`,
so a flag dropped from `docker_run` fails a test rather than going unnoticed.

The aggregator is the one container that runs `--network none`: it reads files
and needs nothing else, and the results directory is its only mount.

Containers are named `dk-<run>-<tool>-<host>`, which is what lets
`bin/dastkit clean` find exactly its own leftovers and nothing else on your
Docker host.

---

## How a scan is planned

Tasks are not a fixed list. Every file in `tools/` is offered the scan, and its
own declared scope and gate decide whether and how often it appears:

1. **Probe.** For each host in scope, `nmap -Pn -sT` against
   `WEB_PORTS,EMAIL_PORTS`, saved as XML. A TCP connect scan deliberately: a SYN
   scan needs `CAP_NET_RAW`, and no dastkit container has any capability at all.
2. **Plan from the probe.** Open ports become URLs (443 → `https://host/`, 8443 →
   `https://host:8443/`, TLS first so the canonical origin survives the
   `MAX_WEB_TARGETS` cap) and mail service targets (`smtp://`, `imaps://`,
   `pops://`). Only ports whose state is actually `open` count.
   For the `tls` scope the same probe is read differently: 443, 8443, 465, 993 and
   995 are TLS from the first byte, while 25, 143 and 110 are audited after
   STARTTLS. Ports outside those lists (587, 4433, …) go in `TLSPQC_EXTRA_PORTS`.
3. **Skip what does not apply.** A host with no open mail port marks the email
   tasks `skipped`, not `failed`, and the report distinguishes the two.
4. **Per-domain tasks run once.** `checkdmarc` and the DNS group are domain-level
   checks, so they are planned per domain rather than per host.

If a probe finds nothing, the web tasks fall back to `https://<host>/` rather
than doing nothing at all.

Every tool runs in registry order rather than grouped by host, so every probe
completes before the first ZAP scan starts and any web task can read the port
map for any host the moment it begins.

### Adding a tool

One file in `tools/`, named `NN-<id>.sh`, declaring the metadata block and a
`tool_run` that calls `docker_run`:

```bash
tool_id="example"          # unique; what the operator sees in the plan
tool_name="Example"        # human name
tool_reports_as="example"  # the name its findings arrive under in the report
tool_scope="web"           # probe | web | email | dns | tls
tool_gate="host"           # host | domain | nodomain | apispec
tool_image="$IMAGE_WEBSCAN"
tool_precision=70          # must match report/aggregate.py
tool_desc="One line, shown by ./bin/dastkit tools"

tool_run() { ... }         # sdir host logf [args] -> 0 done, 1 failed, 3 paused, 5 skipped
```

Nothing else in `bin/dastkit` knows any tool by name. The test suite then holds
you to the rest: the id has to be unique, the metadata block complete, the
declared precision and category have to match what `report/aggregate.py`
believes, and the tool has to appear in the table above.

---

## Configuration

Everything is in `config/`, as plain `KEY="value"` bash. `config/dastkit.conf`
holds the global settings; each tool has its own annotated file under
`config/web/`, `config/email/`, `config/dns/` or `config/tls/`. They are read at the start of
every command, and `./bin/dastkit config` prints all of them with their comments.
Precedence, lowest to highest: `config/dastkit.conf` → the per-tool files →
`config/images.lock` (written by `pin`) → environment → CLI flags.

The settings you will actually reach for:

| Key | File | Why you would change it |
|---|---|---|
| `WEB_PORTS`, `EMAIL_PORTS` | `dastkit.conf` | The ports probed, and which scope's tools a discovered port triggers |
| `MAX_WEB_TARGETS` | `dastkit.conf` | Cap on distinct URLs per host fed to ZAP and Nuclei (default 4) |
| `RECON_MAX_HOSTS` | `dastkit.conf` | How many discovered subdomains recon offers to add (default 10) |
| `PAUSE_ON_FAIL` | `dastkit.conf` | `1` stops the scan on the first failed task instead of carrying on |
| `TMO_*` | `dastkit.conf` | Per-task wall-clock limits; raise `TMO_ZAP` for a large application |
| `DK_MEMORY`, `DK_CPUS`, `DK_PIDS` | `dastkit.conf` | The container ceiling every tool runs under |
| `DK_FAIL_ON`, `DK_MIN_CONFIDENCE` | `dastkit.conf` | Report gating, same as the flags |
| `THROTTLE` | `dastkit.conf` | `1` = apply the WAF-friendly profile to every scan by default, same as `--throttle` |
| `TASK_DELAY`, `WEB_TARGET_DELAY` | `dastkit.conf` | **Throttle** — gap between tasks, and between a web tool's per-URL runs (see [Throttling](#throttling-getting-a-scan-past-a-waf)) |
| `ZAP_SPIDER_MINS` | `web/zap.conf` | Crawl budget before the active scan begins |
| `ZAP_THREADS_PER_HOST`, `ZAP_DELAY_MS` | `web/zap.conf` | **Throttle** — active-scan thread count and per-request delay |
| `NUCLEI_TAGS`, `NUCLEI_SEVERITY` | `web/nuclei.conf` | Which templates run at all |
| `NUCLEI_CONCURRENCY`, `NUCLEI_RATE_LIMIT` | `web/nuclei.conf` | **Throttle.** Lower them for production targets |
| `NIKTO_PAUSE`, `NIKTO_MAXTIME` | `web/nikto.conf` | **Throttle** and hard cap per host |
| `WHATWEB_AGGRESSION`, `WHATWEB_WAIT` | `web/whatweb.conf` | `1` stealthy (default), `3` aggressive; **throttle** delay between requests |
| `USERENUM_WORDLIST` | `email/userenum.conf` | Candidate usernames for mail enumeration |
| `TLSPQC_EXTRA_PORTS` | `tls/tlspqc.conf` | TLS ports to audit beyond the ones nmap found open, e.g. `587:smtp 4433` |
| `TLSPQC_HANDSHAKE_TIMEOUT` | `tls/tlspqc.conf` | Seconds per handshake (about 16 per port); lower it for a target that drops packets |
| `DNSRECON_TYPES` | `dns/dnsrecon.conf` | Which record types get a task each |
| `DNSRECON_WORDLIST` | `dns/dnsrecon.conf` | Subdomain brute list, or `builtin` for the packaged top-1M |
| `DNSX_RATELIMIT` | `dns/dnsx.conf` | **Throttle** — DNS queries per second |
| `*_EXTRA_ARGS` | every tool file | Raw arguments appended to that tool's command line |

Every tool file has an `*_EXTRA_ARGS` escape hatch, so a flag the kit does not
model can still be passed without editing any code.

### Images and pinning

`./bin/dastkit pin` resolves the four pulled images to immutable digests and
writes `config/images.lock`, which is loaded on top of the config — so a re-scan
of the same target months later runs the same scanner builds. `unpin` deletes
the lock and floats again; `doctor` says which state you are in.

Pinning freezes the scanner *binaries*, not what they know: Nuclei's templates
and Nikto's database refresh inside those images, so a pinned scan is not a stale
one for signatures — but it is as old as the pin for engine behaviour. Re-pin
periodically.

The six locally-built images cannot be pinned this way and do not need to be:
they carry no registry digest, and each `templates/*/Dockerfile` already pins its
tool to an upstream release tag, with a checksum where the tool ships a tarball.

### Wordlists

`tools/wordlists/subdomains.txt` (408 entries) and `tools/wordlists/users.txt`
(326) are the defaults. Replace them, or point the config at your own — a
relative path resolves against the dastkit folder.

---

## Verifying it works

Two layers, because they prove different things.

```bash
make test        # seconds, no docker
make selftest    # ~30 minutes, needs docker and the images
```

**`make test`** runs 190-odd assertions over the parts that have no live target
in them: the target and scope validators, the tool registry and its agreement
with the aggregator, the planner, the task state machine, the container profile,
and the shared report module — every parser, the correlation, the CVSS
arithmetic, the scoring and both report editions, against checked-in samples of
real tool output. It needs nothing but bash and Python, and pytest for the second
half; the runner says so and skips rather than failing if pytest is missing.
`docker` is never invoked — the container tests use a stub on `PATH` that records
the command line — so the whole suite runs on a machine with no Docker at all.

**`make selftest`** is the part nothing else can substitute for. A tool that
crashes is easy to notice. A tool that exits 0, writes valid JSON and silently
contributes nothing is not — and that is the failure mode that quietly erodes
coverage as upstream images move. `selftest` builds `examples/vuln-web/`, a
deliberately weak nginx (no security headers, a cookie with no flags, directory
indexing over `/backup/`, a readable `/.env` and `/.git/config`, `phpinfo`
output, an ancient jQuery, server tokens on), runs it on a private Docker network
that exists only for the run, scans it with every web tool attached to that same
network, and fails if **any** of them comes back empty or if nothing corroborates
anything. Nothing leaves the host and no third party is touched, which is what
makes it safe to run on a laptop. Budget about half an hour: ZAP spiders for
`ZAP_SPIDER_MINS` before it attacks anything, and Nikto works through its whole
test corpus with `NIKTO_PAUSE` between requests until `NIKTO_MAXTIME` stops it.

It covers the web scope only. The email and DNS scopes need a real mail server
and a real zone, and standing those up here would prove that the fixture works
rather than that the tools do; their coverage rests on the unit tests and on
reading the raw output of a real engagement.

```bash
make check      # lint + the fast tests
make lint       # bash -n, py_compile, shellcheck
tests/run.sh shell     # or just one half
tests/run.sh python
```

---

## The shared report module

`report/aggregate.py` and `report/Dockerfile` are **identical in dastkit and
sastkit**. The same file reads a repository's SARIF and a live scan's ZAP JSON,
normalises both into one finding schema, correlates, scores, and writes the same
six output files. Which half of it runs is a declaration, not a guess:
`raw/_manifest.json` names the kit that wrote the directory.

That is why a static finding and a dynamic one look the same on the page: they
are the same record. A static finding is located by file and line, a dynamic one
by host and URL, and both fill the same fields — so neither the correlator nor
either renderer needs to know which kind it is looking at, and the two projects
can be merged without reconciling two report formats first.
`tests/test_shared_module.py` guards the property in both repositories: if
someone deletes the static half from this copy because "we do not need it here",
that is a failing test.

`aggregate.py` is baked into the aggregator image at build time rather than
bind-mounted, so the image, not the file, is what actually renders a report. An
image built from an older `aggregate.py` therefore keeps writing older reports
indefinitely, and does it silently — the scan succeeds and the counts are right,
so only whatever that engine got wrong is missing from the page. The image is
consequently labelled with the SHA-256 of the file it baked in
(`kit.engine.sha256`), and `scan` and `report` rebuild it whenever the label and
the file on disk disagree. Editing `report/aggregate.py` is enough; there is no
`init` to remember. sastkit does the same thing with the same label.

## Comparison with sastkit

| | sastkit | dastkit |
|---|---|---|
| Tests | Source code at rest | A running system over the network |
| Input | A repository path | A domain or IP, plus a scope |
| Needs | Read access to code | **Written authorisation** for the target |
| Runs | 14 tools, up to 4 in parallel | 15 tools, strictly sequential |
| Duration | Minutes | Hours |
| Interaction | One command, no prompts | Interactive scope / recon / plan prompts |
| Interruption | Re-run it | Pause and resume a task queue |
| Isolation risk | Inbound: the repo under test is untrusted input | Outbound: the target is a third party you can disrupt |
| Entry point | `bin/sastkit` | `bin/dastkit` — same place |
| Tool registry | `tools/NN-<id>.sh` | `tools/NN-<id>.sh` — same shape |
| Report | `report/aggregate.py` | the same file |
| Extra output | SARIF from each tool, an SBOM | Every tool's raw output, kept |

The differences follow from the subject. sastkit's central safety property is
that the repository under test is mounted read-only and cannot influence the
host, because untrusted code is the input. dastkit has no such input to defend
against — its risk is outbound, so its safety properties are throttles, tools
that stop short of exploitation, a plan shown before anything starts, and a
complete evidence trail of what was sent.

---

## Limitations

- **No authenticated scanning.** ZAP runs unauthenticated. Anything behind a
  login is not tested; the report describes the public surface only.
- **A WAF changes everything.** If wafw00f reports one, treat the web findings as
  a lower bound — you are seeing what the WAF let through, and the absence of a
  finding means very little. The report says this on the finding.
- **Sequential by design.** Tasks never run in parallel, which is politeness
  toward the target rather than a missing feature. A many-host scan is long.
- **The probe and the web tools key on different names.** nmap reports findings
  against the resolved address and the web tools against the hostname, so the
  agreement table will not join them even when they are the same machine.
- **Nuclei resolves names itself.** It uses its own resolvers rather than the
  container's, so a target that only resolves through the host's DNS — a private
  zone, a split-horizon view, an `/etc/hosts` entry — is skipped by Nuclei alone
  with `no address found for host`, while every other tool scans it normally.
  Scan such a target by address, or point Nuclei at the right resolver with
  `NUCLEI_EXTRA_ARGS`. This is why `selftest` scans its target by address.
- **tlspqc sees what an OpenSSL 3.5 client sees.** It tests the groups that
  build knows (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`,
  `MLKEM512/768/1024`); the pre-standard `X25519Kyber768Draft00` is not among them,
  and a server that only speaks it is reported as having no post-quantum key
  exchange. OpenSSL 3.5 cannot offer ML-DSA in the TLS handshake, so post-quantum
  *authentication* is judged from the certificate alone, and is reported at
  `info` because no public CA issues such certificates yet. Post-quantum key
  exchange protects against recording today and decrypting later; a classical
  certificate does not have that exposure.
- **Correlation is heuristic.** Two tools describing one defect in very different
  language, with no shared CWE, stay separate.
- **DNS coverage needs a domain.** An IP target with `dns` scope gets a reverse
  lookup and nothing more, unless you pass `--domain`.
- **Rendering-heavy apps.** ZAP's spider handles ordinary sites well; a
  JavaScript application that builds its routes at runtime will be
  under-crawled, and `--api-spec` is the better path there.
- **Arm64.** The locally-built images are multi-arch; if an upstream publishes
  amd64-only, `DK_PLATFORM=linux/amd64` runs it under emulation instead,
  considerably slower.

## Licence

The orchestration code — everything in this directory — is **Apache-2.0**,
copyright Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>. See
[`LICENSE`](LICENSE).

The scanners are not part of this work. dastkit pulls or builds each as a
container image and runs it, and each keeps its own licence. Most are
permissive; the exceptions to read are **Nmap** (NPSL: free for internal use,
but redistributing it inside a proprietary product needs a separate licence) and
the GPL tools (Nikto, WhatWeb, testssl.sh, swaks, dnsrecon, theHarvester), which
run as separate programs and do not affect this repository. The full list is in
[`NOTICE`](NOTICE).
