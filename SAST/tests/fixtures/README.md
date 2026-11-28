# Test fixtures

`raw/` is a hand-written stand-in for a `reports/<repo>/<timestamp>/raw/` directory, small
enough to read in one sitting and shaped to exercise the cases correlation
actually turns on:

| File | What it is there to prove |
|---|---|
| `semgrep.sarif` | The spine. Two code findings the others corroborate, one it reports alone. |
| `gosec.sarif` | Same command injection as Semgrep, at the same line, but labelled CWE-78 where Semgrep says CWE-94 — the CWE-family equivalence case. |
| `bandit.sarif` | Same defect again, with **no CWE at all**, only `B602`. Only the built-in Bandit table can make this agree with anything. |
| `bearer.sarif` | No CWE and no mappable rule id, only a descriptive title — the keyword-inference path. |
| `trivy.json` | A dependency advisory carrying a CVE. |
| `grype.json` | The same advisory on the same package, reached by a different feed. |
| `osv.json` | The same advisory again, but identified by its **GHSA** with the CVE only in `aliases` — the alias-resolution path. |
| `trufflehog.jsonl` | A secret, with a digest. |
| `gitleaks.sarif` | The same secret at the same location, without a digest — the two must still meet. |
| `hadolint.sarif` | A lone low-severity finding from the lowest-precision tool: the confidence penalty, and what `--min-confidence` is expected to drop. |
| `pmd.sarif` | A Java hard-coded key with no CWE in the SARIF (the PMD table supplies CWE-321), and an unclosed resource. |
| `psalm.sarif` | Two taint findings (SQL, shell) addressed by Psalm's numeric rule ids, with the readable name only in the rule's `name`, plus one type-checking note that must be dropped. |
| `shellcheck.json` | The one tool read from its own JSON rather than SARIF: an unquoted substitution (CWE-88, so medium), a warning with no CWE (stays low), and a parse error (medium). |
| `sbom.cdx.json` | Two components, so the SBOM summary has something to count. |
| `_manifest.json` | Tool status, including one `failed` — the report must lead with that. |

The line numbers and package names are consistent across files on purpose. Change
one and the correlation tests will tell you.
