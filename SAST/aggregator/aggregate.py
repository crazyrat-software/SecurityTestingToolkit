#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""The shared sastkit / dastkit aggregator.

One module, byte-identical in both toolkits, so that a finding means the same
thing and reads the same way whether it came from source code at rest or from a
live system over the network — and so the two projects can be merged without
reconciling two report formats first.

It reads every tool's native output from <results>/raw, normalises it into one
finding schema, correlates findings that describe the same defect across tools,
scores them, and writes the report set.

Which parsers run is decided by `raw/_manifest.json`:

    {"kit": "sastkit", ...}   SARIF, Trivy, Grype, OSV, TruffleHog
    {"kit": "dastkit", ...}   ZAP, Nuclei, Nikto, testssl, nmap, checkdmarc, …

Everything after parsing — correlation, scoring, references, and all four
output documents — is common to both. A static finding is located by file and
line, a dynamic one by host and URL; both fill the same fields, so neither the
correlator nor the renderers need to know which kind they are looking at.

Correlation is the point of running many tools instead of one. Two independent
tools pointing at the same place with the same CWE is a much stronger signal
than either alone, and a finding only one low-precision tool reports is worth
triaging last. Both facts are lost if you simply concatenate the output.

Standard library only — it runs inside a slim Python container with the results
directory as its only writable mount. A static scan may also mount the scanned
repository read-only at --source, which is what lets report-full.html quote the
code each finding is about.
"""

from __future__ import annotations

import argparse
import copy
import datetime as _dt
import difflib
import glob
import hashlib
import html
import json
import math
import os
import re
import sys
import urllib.parse
import xml.etree.ElementTree as ET
from collections import defaultdict

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
SEV_BASE = {"critical": 45, "high": 35, "medium": 22, "low": 12, "info": 5}

# The two halves of the finding taxonomy. `category` carries one of these for
# every finding, and it is what the report's type filter, the correlator's
# bucketing and the guidance fallback all key on.
STATIC_CATEGORIES = ("sast", "sca", "secrets", "iac")
DYNAMIC_CATEGORIES = ("web", "email", "dns", "tls", "recon", "probe")

CATEGORY_LABEL = {
    "sast": "Code (SAST)", "sca": "Dependencies (SCA)",
    "secrets": "Secrets", "iac": "Infrastructure as code",
    "web": "Web (http/https/api)", "email": "Email (smtp/imap/pop3)",
    "dns": "DNS", "tls": "TLS / post-quantum", "recon": "Recon", "probe": "Probe",
}

# Per-kit wording. The two toolkits produce the same document; only the name of
# the thing under test, and the sentence describing what was not looked at,
# differ. Everything else in the report is shared.
KITS = {
    "sastkit": {
        "title": "sastkit",
        "subject": "Repository",
        "sarif_name": "sastkit.sarif",
        "unit": "repository",
        "caveat": (
            "A clean result is evidence of nothing found, not evidence of nothing "
            "there. Static analysis cannot see runtime configuration, data that "
            "arrives from outside the repository, or a defect no rule describes."
        ),
    },
    "dastkit": {
        "title": "dastkit",
        "subject": "Target",
        "sarif_name": "dastkit.sarif",
        "unit": "target",
        "caveat": (
            "A clean result is evidence of nothing found, not evidence of nothing "
            "there. Dynamic testing sees only what the target exposed to this "
            "scan: unauthenticated surface, on the ports that answered, through "
            "whatever WAF or rate limit sat in the path. Read the task table "
            "above before treating a scope as covered."
        ),
    },
}

# How much each tool's say is worth when scoring confidence. Derived from how
# much dataflow context the tool actually has: advisory-database lookups are
# near-deterministic, whole-program analysers are good, single-file pattern
# matchers are the noisiest.
TOOL_PRECISION = {
    # --- static (sastkit) ---
    "osv": 90, "trivy": 85, "grype": 85,
    "semgrep": 75, "checkov": 75,
    "bearer": 70, "brakeman": 70, "gitleaks": 70,
    "gosec": 65, "trufflehog": 65,
    "bandit": 60, "njsscan": 60, "shellcheck": 60,
    "hadolint": 55, "pmd": 50, "psalm": 65,
    # --- dynamic (dastkit) ---
    # Same principle, applied to how much the tool actually observed. Reading a
    # published DNS record or completing a TLS handshake is near-deterministic;
    # confirming a defect by sending a request and reading the answer is strong;
    # matching a response against a signature list is weaker; and a scanner
    # whose corpus is a decade of paths that used to exist somewhere is the
    # noisiest thing in either kit.
    "checkdmarc": 90, "testssl.sh": 90, "tlspqc": 90,
    "nmap": 85, "dnsx": 85, "swaks": 85,
    "zap": 80, "subfinder": 80, "dnsrecon": 80,
    "nuclei": 75,
    "dnstwist": 70, "reverse": 70,
    "wafw00f": 65,
    "whatweb": 60, "mailenum": 60,
    "theHarvester": 55,
    "nikto": 45,
}

# The category a tool's findings get when the parser does not set one itself.
# Several dynamic tools run in more than one scope — nmap probes ports, reads
# mail NSE output and enumerates DNS — so their parsers pass an explicit
# category and this is only the fallback.
CATEGORY_OF_TOOL = {
    # --- static (sastkit) ---
    "semgrep": "sast", "bearer": "sast", "bandit": "sast", "njsscan": "sast",
    "gosec": "sast", "brakeman": "sast", "shellcheck": "sast", "pmd": "sast", "psalm": "sast",
    "trivy": "sca", "grype": "sca", "osv": "sca",
    "gitleaks": "secrets", "trufflehog": "secrets",
    "checkov": "iac", "hadolint": "iac",
    # --- dynamic (dastkit) ---
    "zap": "web", "nuclei": "web", "nikto": "web",
    "whatweb": "web", "wafw00f": "web",
    "testssl.sh": "email", "mailenum": "email", "swaks": "email",
    "checkdmarc": "email",
    "tlspqc": "tls",
    "dnsrecon": "dns", "subfinder": "dns", "theHarvester": "dns",
    "dnsx": "dns", "dnstwist": "dns", "reverse": "dns",
    "nmap": "probe",
}

# Bandit's SARIF carries no CWE data whatsoever — just test ids like B602. Without
# this table its findings can never correlate with any other tool's, which costs
# most of the cross-tool agreement on Python code. Mapping is from Bandit's own
# test documentation.
BANDIT_CWE = {
    "B101": 703, "B102": 78, "B103": 732, "B104": 605, "B105": 259, "B106": 259,
    "B107": 259, "B108": 377, "B110": 703, "B112": 703, "B113": 400,
    "B201": 94, "B202": 22,
    "B301": 502, "B302": 502, "B303": 327, "B304": 327, "B305": 327, "B306": 377,
    "B307": 95, "B308": 80, "B310": 22, "B311": 330, "B312": 319, "B313": 20,
    "B314": 20, "B315": 20, "B316": 20, "B317": 20, "B318": 20, "B319": 20,
    "B320": 20, "B321": 319, "B323": 295, "B324": 327, "B325": 377,
    "B401": 319, "B402": 319, "B403": 502, "B404": 78, "B405": 20, "B406": 20,
    "B407": 20, "B408": 20, "B409": 20, "B410": 20, "B411": 20, "B412": 20,
    "B413": 327,
    "B501": 295, "B502": 327, "B503": 327, "B504": 327, "B505": 326, "B506": 20,
    "B507": 295, "B508": 319, "B509": 327,
    "B601": 78, "B602": 78, "B603": 78, "B604": 78, "B605": 78, "B606": 78,
    "B607": 78, "B608": 89, "B609": 78, "B610": 89, "B611": 89, "B612": 532,
    "B613": 94, "B614": 502,
    "B701": 94, "B702": 80, "B703": 80,
}

# PMD's SARIF names the rule (HardCodedCryptoKey) and links its documentation but
# carries no CWE. Mapped from PMD's rule descriptions; only the rules that are
# weaknesses in the CWE sense, so the style-adjacent ones stay unmapped.
PMD_CWE = {
    "HardCodedCryptoKey": 321, "InsecureCryptoIv": 329,
    "CloseResource": 772, "EmptyCatchBlock": 390,
    "AvoidUsingHardCodedIP": 547,
}

# Psalm's SARIF numbers its rules ("244") and puts the issue's name (TaintedSql)
# in the rule's `name`; no CWE anywhere. Mapped from Psalm's taint issue types.
# TaintedTextWithQuotes is output reaching an attribute-quoted HTML context, so it
# is the same weakness as TaintedHtml and lands in the same CWE family.
PSALM_CWE = {
    "TaintedSql": 89, "TaintedHtml": 79, "TaintedTextWithQuotes": 79,
    "TaintedShell": 78, "TaintedFile": 22, "TaintedInclude": 98,
    "TaintedEval": 95, "TaintedCallable": 94, "TaintedUnserialize": 502,
    "TaintedSSRF": 918, "TaintedHeader": 113, "TaintedLdap": 90,
    "TaintedXpath": 643, "TaintedExtract": 621,
    "TaintedUserSecret": 200, "TaintedSystemSecret": 200,
}

# ShellCheck's json1 carries an SC code and a message but no CWE. Only the codes
# where the unquoted or unevaluated expansion is a way into a command line are
# mapped; the rest (a missing shebang, an unused variable) are not weaknesses in
# the CWE sense and stay unmapped rather than be given a made-up one. Words that
# split or glob into extra arguments are argument injection (CWE-88).
SHELLCHECK_CWE = {
    2046: 88, 2068: 88, 2086: 88,      # unquoted expansions -> extra arguments
    2091: 78, 2029: 78,                # executes output / expands on the wrong side of ssh
    2294: 95,                          # eval over an expanded array
}

# ShellCheck's own levels. An "error" is mostly a construct that does not parse or
# does not do what it says, not an exploitable defect, and a warning is usually a
# robustness note; so none of them reach high. A warning on a code that maps to a
# CWE (SHELLCHECK_CWE) is the injection-relevant kind and is a medium instead.
SHELLCHECK_SEV = {"error": "medium", "warning": "low", "info": "info", "style": "info"}

# Bearer, and several others, emit no CWE at all but do use descriptive rule ids
# ("python_lang_weak_hash_md5") and titles. CWE is the only vocabulary shared
# across tools, so without something here those findings can never corroborate
# anyone else's. Applied ONLY when a finding carries no CWE of its own; ordered
# most-specific first, since the first match wins.
CWE_KEYWORDS = [
    (r"sql\s*inject|sqli\b",                                  89),
    (r"command\s*inject|os\s*command|shell\s*(true|inject)|child_process|subprocess", 78),
    (r"template\s*inject",                                  1336),
    (r"cross[- ]site\s*script|\bxss\b",                       79),
    (r"cross[- ]site\s*request|\bcsrf\b",                    352),
    (r"path\s*travers|directory\s*travers|zip\s*slip",         22),
    (r"deserializ|unserializ|pickle|yaml[._ ]?load|marshal",  502),
    (r"\bssrf\b|server[- ]side\s*request",                    918),
    (r"(open|unvalidated|unprotected|unsafe)\s*redirect",     601),
    (r"unescaped\s*(parameter|value|input|output)|missing\s*escap", 79),
    (r"xml\s*external|\bxxe\b",                               611),
    (r"ldap\s*inject",                                        90),
    (r"weak\s*hash|\bmd5\b|\bsha1\b|insecure\s*hash",        327),
    (r"weak\s*(cipher|crypto|encryption)|insecure\s*cipher",  327),
    (r"weak\s*key|key\s*(size|length)",                      326),
    (r"certificate\s*verif|ssl\s*verif|tls\s*verif|verify\s*=\s*false", 295),
    (r"hard[- ]?coded\s*(secret|password|credential|key)|secret\s*detected", 798),
    (r"insecure\s*random|weak\s*random|predictable|\bprng\b", 330),
    (r"\beval\b|code\s*inject",                                95),
    (r"log\s*inject|sensitive.*log|log.*sensitive",           532),
    (r"debug\s*(mode|=\s*true|enabled)",                      489),
    (r"bind.*all\s*interface|0\.0\.0\.0",                     605),
    (r"clear[- ]?text|unencrypted|plain\s*text\s*transmission", 319),
]
CWE_KEYWORDS = [(re.compile(p, re.I), c) for p, c in CWE_KEYWORDS]


def infer_cwe(*blobs):
    """Best-effort CWE for a finding whose tool did not supply one."""
    text = " ".join(str(b) for b in blobs if b)
    for pattern, cwe in CWE_KEYWORDS:
        if pattern.search(text):
            return {f"CWE-{cwe}"}
    return set()


CWE_RE = re.compile(r"CWE[-_ ]?(\d{1,4})", re.I)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
GHSA_RE = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", re.I)


# ---------------------------------------------------------------------------
# references
# ---------------------------------------------------------------------------
# A finding is only actionable if the reader can get from it to an authority.
# Every link this file emits therefore points at a primary source and nowhere
# else: the identifier registries for vulnerabilities (cve.org, NVD, the GitHub
# Advisory Database, MITRE's CWE), and, for "how do I actually fix this class of
# defect", the OWASP Cheat Sheet Series, MDN and Snyk Learn.
#
# Two rules keep the links honest, and both matter because the container has no
# network and nothing here can be checked at render time:
#
#   1. Identifier URLs are built from a pattern, but only around an identifier
#      the tools reported — an id that does not exist yields a registry page
#      saying so, never a wrong answer.
#   2. Guidance URLs are never generated. They are a fixed table of pages that
#      were each fetched and confirmed to resolve when the table was written.
#      Nothing interpolates a slug into a documentation host and hopes.

CVE_URL = "https://www.cve.org/CVERecord?id={}"
NVD_URL = "https://nvd.nist.gov/vuln/detail/{}"
GHSA_URL = "https://github.com/advisories/{}"
CWE_URL = "https://cwe.mitre.org/data/definitions/{}.html"

_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/{}_Cheat_Sheet.html".format
_SNYK = "https://learn.snyk.io/lesson/{}/".format
_MDN = "https://developer.mozilla.org/en-US/docs/{}".format

# Trusted hosts, as an allowlist over every link sastkit *chooses*. The test
# suite asserts it, so a careless addition to the tables below fails a test
# rather than the reader's trust. The one kind of link not covered is the
# "tool" reference, which is whatever help URI the scanner itself supplied —
# passed through, and labelled with its host so the reader can see where it goes.
TRUSTED_HOSTS = (
    "www.cve.org", "nvd.nist.gov", "cwe.mitre.org", "github.com",
    "osv.dev", "cheatsheetseries.owasp.org", "owasp.org",
    "developer.mozilla.org", "infosec.mozilla.org",
    "learn.snyk.io", "security.snyk.io",
    # Mail and DNS posture is defined by RFCs and nothing else. For SPF, DMARC,
    # MTA-STS and DNSSEC the specification *is* the primary source, in the same
    # way cve.org is for a CVE, so the IETF datatracker joins the list rather
    # than these findings being sent to a second-hand summary of the RFC.
    "datatracker.ietf.org",
    # Likewise the post-quantum standards: FIPS 203 (ML-KEM) is the definition
    # of the algorithm the tls findings are about, not a commentary on it.
    "csrc.nist.gov",
)

# The RFCs that define mail and DNS posture. A fixed table, like the rest: the
# number is not interpolated from anything a tool reported.
_RFC = "https://datatracker.ietf.org/doc/html/rfc{}".format
RFC_SPF = ("RFC 7208 — Sender Policy Framework", _RFC(7208))
RFC_DMARC = ("RFC 7489 — DMARC", _RFC(7489))
RFC_MTASTS = ("RFC 8461 — SMTP MTA Strict Transport Security", _RFC(8461))
RFC_TLSRPT = ("RFC 8460 — SMTP TLS Reporting", _RFC(8460))
RFC_DNSSEC = ("RFC 4033 — DNS Security Introduction", _RFC(4033))
RFC_STARTTLS = ("RFC 3207 — SMTP over TLS", _RFC(3207))
RFC_TLS13 = ("RFC 8446 — TLS 1.3", _RFC(8446))
RFC_TLS_LEGACY = ("RFC 8996 — Deprecating TLS 1.0 and TLS 1.1", _RFC(8996))
FIPS_203 = ("NIST FIPS 203 — ML-KEM", "https://csrc.nist.gov/pubs/fips/203/final")
TLS_HYBRID_MLKEM = ("IETF draft — ECDHE-MLKEM hybrid key exchange for TLS 1.3",
                    "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/")

# Remediation guidance by weakness class. Matched in order, first hit wins, so
# the more specific families come before the general ones — CWE-532 (secrets in
# a log) is a secrets problem before it is a logging one.
GUIDANCE = [
    ({89, 564, 943}, [
        ("OWASP — SQL injection prevention", _OWASP("SQL_Injection_Prevention")),
        ("Snyk Learn — SQL injection", _SNYK("sql-injection")),
    ]),
    ({77, 78, 88, 624}, [
        ("OWASP — OS command injection defence", _OWASP("OS_Command_Injection_Defense")),
    ]),
    ({79, 80, 83, 116}, [
        ("OWASP — cross-site scripting prevention", _OWASP("Cross_Site_Scripting_Prevention")),
        ("MDN — cross-site scripting", _MDN("Web/Security/Attacks/XSS")),
    ]),
    ({22, 23, 35, 36, 73}, [
        ("OWASP — input validation", _OWASP("Input_Validation")),
        ("Snyk Learn — directory traversal", _SNYK("directory-traversal")),
    ]),
    ({798, 259, 321, 522, 532, 540}, [
        ("OWASP — secrets management", _OWASP("Secrets_Management")),
        ("Snyk Learn — hardcoded secrets", _SNYK("hardcoded-secrets")),
    ]),
    ({915, 1287}, [
        ("OWASP — mass assignment", _OWASP("Mass_Assignment")),
    ]),
    ({502}, [
        ("OWASP — deserialisation", _OWASP("Deserialization")),
    ]),
    ({94, 95, 96, 1336}, [
        ("OWASP — injection prevention", _OWASP("Injection_Prevention")),
    ]),
    ({90}, [
        ("OWASP — LDAP injection prevention", _OWASP("LDAP_Injection_Prevention")),
    ]),
    ({611, 776, 827}, [
        ("OWASP — XXE prevention", _OWASP("XML_External_Entity_Prevention")),
    ]),
    ({918}, [
        ("OWASP — SSRF prevention", _OWASP("Server_Side_Request_Forgery_Prevention")),
    ]),
    ({601}, [
        ("OWASP — unvalidated redirects and forwards", _OWASP("Unvalidated_Redirects_and_Forwards")),
    ]),
    ({352}, [
        ("OWASP — CSRF prevention", _OWASP("Cross-Site_Request_Forgery_Prevention")),
    ]),
    ({256, 257, 261, 916}, [
        ("OWASP — password storage", _OWASP("Password_Storage")),
    ]),
    ({326, 327, 328, 759, 760, 1240}, [
        ("OWASP — cryptographic storage", _OWASP("Cryptographic_Storage")),
        ("Snyk Learn — insecure hash", _SNYK("insecure-hash")),
    ]),
    ({330, 338, 340}, [
        ("OWASP — cryptographic storage", _OWASP("Cryptographic_Storage")),
        ("MDN — crypto.getRandomValues()", _MDN("Web/API/Crypto/getRandomValues")),
        ("Snyk Learn — insecure randomness", _SNYK("insecure-randomness")),
    ]),
    ({295, 297, 298, 299, 319, 599}, [
        ("OWASP — transport layer security", _OWASP("Transport_Layer_Security")),
        ("Mozilla — TLS configuration", _MDN("Web/Security/Practical_implementation_guides/TLS")),
    ]),
    ({285, 306, 639, 732, 862, 863}, [
        ("OWASP — authorization", _OWASP("Authorization")),
        ("OWASP — insecure direct object reference prevention",
         _OWASP("Insecure_Direct_Object_Reference_Prevention")),
    ]),
    ({287, 307, 384, 613, 620}, [
        ("OWASP — authentication", _OWASP("Authentication")),
        ("OWASP — session management", _OWASP("Session_Management")),
    ]),
    ({614, 1004, 1275}, [
        ("MDN — Set-Cookie", _MDN("Web/HTTP/Reference/Headers/Set-Cookie")),
        ("OWASP — session management", _OWASP("Session_Management")),
    ]),
    ({693, 942, 1021}, [
        ("MDN — content security policy", _MDN("Web/HTTP/Guides/CSP")),
        ("Mozilla — web security guidelines", "https://infosec.mozilla.org/guidelines/web_security"),
    ]),
    ({346, 942}, [
        ("OWASP — HTTP security headers", _OWASP("HTTP_Headers")),
    ]),
    ({200, 209, 215, 489, 497}, [
        ("OWASP — error handling", _OWASP("Error_Handling")),
    ]),
    ({117, 778}, [
        ("OWASP — logging", _OWASP("Logging")),
    ]),
    ({434}, [
        ("OWASP — file upload", _OWASP("File_Upload")),
    ]),
    ({1321}, [
        ("Snyk Learn — prototype pollution", _SNYK("prototype-pollution")),
    ]),
    ({400, 730, 1333}, [
        ("OWASP — denial of service", _OWASP("Denial_of_Service")),
        ("Snyk Learn — regular expression denial of service", _SNYK("redos")),
    ]),
]

# The fallback when no CWE matched, or when the tool reported no CWE at all.
# Keyed on the finding's category, which every finding has.
CATEGORY_GUIDANCE = {
    "sca": [("OWASP — vulnerable dependency management",
             _OWASP("Vulnerable_Dependency_Management"))],
    "secrets": [("OWASP — secrets management", _OWASP("Secrets_Management")),
                ("Snyk Learn — hardcoded secrets", _SNYK("hardcoded-secrets"))],
    "iac": [("OWASP — infrastructure as code security",
             _OWASP("Infrastructure_as_Code_Security"))],
    "sast": [("OWASP — input validation", _OWASP("Input_Validation"))],
    # --- dynamic categories ---
    "web": [("OWASP — HTTP security response headers", _OWASP("HTTP_Headers")),
            ("OWASP — input validation", _OWASP("Input_Validation"))],
    "email": [("OWASP — transport layer security", _OWASP("Transport_Layer_Security")),
              RFC_DMARC],
    "dns": [RFC_DNSSEC],
    "tls": [FIPS_203, TLS_HYBRID_MLKEM, RFC_TLS13],
    # A port that answered and a subdomain that resolved are observations, not
    # defects. Nothing generic is worth linking; the CWE and identifier links
    # still attach when a parser supplied one.
    "recon": [],
    "probe": [],
}

# Docker findings get the Docker sheet rather than the general IaC one.
DOCKER_GUIDANCE = [("OWASP — Docker security", _OWASP("Docker_Security"))]
KUBERNETES_GUIDANCE = [("OWASP — Kubernetes security", _OWASP("Kubernetes_Security"))]

# ---------------------------------------------------------------------------
# remediation text
# ---------------------------------------------------------------------------
# Guidance links say where to read about a defect class; this says what to do
# about this finding, in a sentence, in the report itself. It is only ever a
# fallback: where a tool supplied its own remediation — ZAP and Nuclei usually
# do, and theirs is written against the specific rule that fired — that text is
# used instead and this table is not consulted.
#
# Matched on a substring of the rule or template id, first hit wins, so the
# specific entries come before the general ones.
REMEDIATION_HINTS = [
    ("weak-cipher", "Disable legacy protocols (TLS 1.0/1.1) and CBC-mode cipher suites. "
                    "Offer only TLS 1.2+ with AEAD ciphers such as AES-GCM or "
                    "CHACHA20-POLY1305, and prefer forward-secret (ECDHE) key exchange."),
    ("ssl", "Review the TLS configuration against current best practice (Mozilla SSL "
            "Configuration Generator, or testssl.sh's own output). Remove weak "
            "protocols, ciphers and key sizes."),
    ("tls", "Review the TLS configuration against current best practice. Remove weak "
            "protocols, ciphers and renegotiation support."),
    ("missing-security-header", "Add the missing HTTP security response headers "
                                "(Content-Security-Policy, X-Content-Type-Options, "
                                "Strict-Transport-Security, Referrer-Policy) at the web "
                                "server or CDN edge."),
    ("hsts", "Send a Strict-Transport-Security header with an adequate max-age "
             "(>= 31536000) over HTTPS, and consider includeSubDomains and preload."),
    ("cookie", "Set the Secure, HttpOnly and SameSite attributes on session and "
               "sensitive cookies."),
    ("cors", "Restrict Access-Control-Allow-Origin to a trusted allow-list. Do not "
             "reflect arbitrary origins, and never combine a wildcard origin with "
             "credentials."),
    ("cname", "Remove dangling or unused DNS CNAME records pointing at de-provisioned "
              "services, which can be claimed by someone else and used to serve content "
              "from your domain."),
    ("takeover", "Remove or reclaim the dangling DNS record pointing at the third-party "
                 "service before someone else registers it."),
    ("xmlrpc", "Disable XML-RPC if it is unused, or restrict access to it. It enables "
               "pingback abuse and credential brute-forcing via system.multicall."),
    ("open-relay", "Reconfigure the mail server to refuse relaying for unauthenticated "
                   "or external senders. An open relay will be found and abused."),
    ("zone-transfer", "Restrict AXFR zone transfers to authorised secondary nameservers "
                      "only. A full zone is a map of the estate."),
    ("enum-users", "Return uniform responses for valid and invalid recipients, and "
                   "disable VRFY and EXPN, so the mail server cannot be used to confirm "
                   "which accounts exist."),
    ("starttls", "Enable STARTTLS on the MTA and prefer, or require, TLS for mail "
                 "transport."),
    ("debug", "Disable debug and verbose error output in production, and remove the "
              "headers that advertise it."),
    ("backup", "Remove backup, archive and editor temporary files from the document "
               "root; they are frequently readable copies of source or configuration."),
    ("directory-listing", "Disable automatic directory indexing on the web server."),
    ("exposure", "Restrict public access to the exposed resource, or remove it if it is "
                 "not required."),
    ("detect", "Informational technology fingerprint. No fix is required; reduce "
               "version disclosure where feasible."),
    ("waf", "Informational. Confirm the WAF is in blocking rather than monitor mode, "
            "and that it is tuned for this application."),
    ("whois", "Informational registration data. No action required."),
]

GENERIC_REMEDIATION = (
    "Confirm the finding by hand, then apply the vendor or framework hardening "
    "guidance in the referenced material. Track the remediation and re-test.")


def remediation_for(key_text, tags=None):
    """Fallback remediation sentence for a rule the tool said nothing about."""
    hay = (str(key_text or "") + " " + " ".join(tags or [])).lower()
    for needle, text in REMEDIATION_HINTS:
        if needle in hay:
            return text
    return GENERIC_REMEDIATION

# Package ecosystems, as the three SCA tools spell them, mapped to the two
# advisory databases that can be addressed by package name. Trivy reports its
# own `Type`, Grype its artifact type and OSV the canonical ecosystem, so the
# same dependency arrives under three different words.
ECOSYSTEMS = {
    # normalised -> (OSV ecosystem, Snyk path segment)
    "python": ("PyPI", "pip"), "python-pkg": ("PyPI", "pip"), "pip": ("PyPI", "pip"),
    "pypi": ("PyPI", "pip"), "poetry": ("PyPI", "pip"), "pipenv": ("PyPI", "pip"),
    "npm": ("npm", "npm"), "node-pkg": ("npm", "npm"), "yarn": ("npm", "npm"),
    "javascript": ("npm", "npm"), "pnpm": ("npm", "npm"),
    "go": ("Go", "golang"), "gomod": ("Go", "golang"), "go-module": ("Go", "golang"),
    "golang": ("Go", "golang"), "gobinary": ("Go", "golang"),
    "java": ("Maven", "maven"), "java-archive": ("Maven", "maven"),
    "maven": ("Maven", "maven"), "gradle": ("Maven", "maven"), "jar": ("Maven", "maven"),
    "gem": ("RubyGems", "rubygems"), "gemspec": ("RubyGems", "rubygems"),
    "rubygems": ("RubyGems", "rubygems"), "bundler": ("RubyGems", "rubygems"),
    "ruby": ("RubyGems", "rubygems"),
    "composer": ("Packagist", "composer"), "packagist": ("Packagist", "composer"),
    "php": ("Packagist", "composer"), "php-composer": ("Packagist", "composer"),
    "nuget": ("NuGet", "nuget"), "dotnet": ("NuGet", "nuget"),
    "dotnet-core": ("NuGet", "nuget"),
    "cargo": ("crates.io", "cargo"), "rust": ("crates.io", "cargo"),
    "rust-crate": ("crates.io", "cargo"), "crates.io": ("crates.io", "cargo"),
    "hex": ("Hex", "hex"), "elixir": ("Hex", "hex"),
    # Distro packages: OSV carries them, Snyk addresses them differently.
    "alpine": ("Alpine", ""), "apk": ("Alpine", ""),
    "debian": ("Debian", ""), "dpkg": ("Debian", ""), "ubuntu": ("Ubuntu", ""),
}


def _cwe_ints(cwes):
    out = set()
    for c in cwes:
        try:
            out.add(int(str(c).split("-")[1]))
        except (IndexError, ValueError):
            continue
    return out


def guidance_for(cwes, category, tools, file_path=""):
    """The one or two 'how do I fix this' links for a finding."""
    ints = _cwe_ints(cwes)
    for family, links in GUIDANCE:
        if ints & family:
            return links
    if "hadolint" in tools or os.path.basename(file_path or "").lower().startswith("dockerfile"):
        return DOCKER_GUIDANCE
    if category == "iac" and re.search(r"\.ya?ml$", file_path or "") and "kubernetes" in (file_path or "").lower():
        return KUBERNETES_GUIDANCE
    return CATEGORY_GUIDANCE.get(category, [])


def package_references(pkg):
    """Advisory-database pages for a dependency, by name and ecosystem."""
    if not pkg or not pkg.get("name"):
        return []
    name = str(pkg["name"])
    osv_eco, snyk_eco = ECOSYSTEMS.get(str(pkg.get("ecosystem") or "").lower(), ("", ""))
    query = {"q": name}
    if osv_eco:
        query["ecosystem"] = osv_eco
    out = [("OSV — advisories for " + name,
            "https://osv.dev/list?" + urllib.parse.urlencode(query))]
    if snyk_eco:
        out.append(("Snyk — " + name + " package advisories",
                    "https://security.snyk.io/package/{}/{}".format(
                        snyk_eco, urllib.parse.quote(name, safe=""))))
    return out


def primary_reference(finding):
    """The one link worth spending a table cell on, as markdown.

    Identity first — a CVE names the exact defect — then the weakness class,
    then whatever guidance was matched. Anything is better than nothing here:
    a reader triaging a pull request comment has no other way through.
    """
    refs = finding.get("references") or []
    for kind in ("cve", "advisory", "cwe", "guidance", "package", "tool"):
        for ref in refs:
            if ref["kind"] == kind:
                label = ref["label"].split(" (")[0].replace("|", "\\|")
                return f"[{label}]({ref['url']})"
    return "—"


def build_references(finding):
    """Every authority worth following for one merged finding, best first.

    Ordered the way a reader uses them: what exactly is this (the identifier
    registries), what class of defect is it (CWE), how do I fix it (guidance),
    what else is known about this package, and finally whatever the tool itself
    linked to.
    """
    refs = []
    seen = set()

    def add(kind, label, url):
        if url and url not in seen:
            seen.add(url)
            refs.append({"kind": kind, "label": label, "url": url})

    for cve in finding.get("cve", []):
        add("cve", cve + " (cve.org)", CVE_URL.format(cve))
        add("cve", cve + " (NVD)", NVD_URL.format(cve))
    for ghsa in finding.get("ghsa", []):
        add("advisory", ghsa + " (GitHub Advisory Database)", GHSA_URL.format(ghsa))
    for cwe in finding.get("cwe", []):
        number = str(cwe).split("-")[-1]
        if number.isdigit():
            add("cwe", cwe + " (MITRE)", CWE_URL.format(number))
    for label, url in guidance_for(finding.get("cwe", []), finding.get("category", ""),
                                   finding.get("tools", []), finding.get("file", "")):
        add("guidance", label, url)
    for label, url in package_references(finding.get("package")):
        add("package", label, url)

    # Links the scanner itself supplied — a Nuclei template's reference list, a
    # ZAP alert's reading, a rule's documentation page. Passed through unchanged
    # and labelled with the host they lead to, because unlike everything above
    # they were not chosen here and cannot be vouched for.
    for url in finding.get("refs", []) or []:
        if str(url).startswith(("http://", "https://")):
            host = urllib.parse.urlparse(url).netloc
            add("tool", "Reference (" + host + ")", url)
    help_uri = finding.get("help_uri") or ""
    if help_uri.startswith(("http://", "https://")):
        host = urllib.parse.urlparse(help_uri).netloc
        add("tool", "Rule documentation (" + host + ")", help_uri)
    return refs


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def norm_sev(value, default="medium"):
    if value is None:
        return default
    v = str(value).strip().lower()
    if v in SEV_RANK:
        return v
    return {
        "error": "high", "warning": "medium", "note": "low", "none": "info",
        "moderate": "medium", "important": "high", "negligible": "info",
        "unknown": "info", "informational": "info", "warn": "medium",
        "blocker": "critical", "major": "high", "minor": "low",
    }.get(v, default)


def sev_from_cvss(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return "info"


def _cvss_roundup(x):
    """CVSS v3.1 Appendix A roundup — one decimal, always away from zero."""
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector):
    """Compute a CVSS v3.0/3.1 base score from its vector string.

    Several dynamic tools ship a vector but no score. Deriving it here is
    arithmetic on published constants, not a judgement — and it is the only
    number in the report that is comparable across tools, so it is worth having.
    Returns None for anything that is not a complete, well-formed base vector;
    no score is ever invented for a finding that arrived without one.
    """
    if not vector:
        return None
    try:
        parts = dict(p.split(":", 1) for p in str(vector).split("/") if ":" in p)
    except ValueError:
        return None
    AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    AC = {"L": 0.77, "H": 0.44}
    UI = {"N": 0.85, "R": 0.62}
    PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27},
          "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
    CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
    scope = parts.get("S", "U")
    if scope not in PR:
        return None
    try:
        av, ac, ui = AV[parts["AV"]], AC[parts["AC"]], UI[parts["UI"]]
        pr = PR[scope][parts["PR"]]
        c, i, a = CIA[parts["C"]], CIA[parts["I"]], CIA[parts["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * av * ac * pr * ui
    raw = min(impact + exploitability, 10.0)
    if scope == "C":
        raw = min(1.08 * (impact + exploitability), 10.0)
    return _cvss_roundup(raw)


def worst(severities):
    known = [s for s in severities if s in SEV_RANK]
    return min(known, key=lambda s: SEV_RANK[s]) if known else "info"


def extract_cwes(*blobs):
    out = set()
    for b in blobs:
        if not b:
            continue
        for m in CWE_RE.finditer(json.dumps(b) if not isinstance(b, str) else b):
            out.add("CWE-" + str(int(m.group(1))))
    return sorted(out, key=lambda c: int(c.split("-")[1]))


def extract_ids(*blobs):
    cves, ghsas = set(), set()
    for b in blobs:
        if not b:
            continue
        text = json.dumps(b) if not isinstance(b, str) else b
        cves.update(m.group(0).upper() for m in CVE_RE.finditer(text))
        ghsas.update(m.group(0) for m in GHSA_RE.finditer(text))
    return sorted(cves), sorted(ghsas)


def cwes_from_relationships(rule):
    """SARIF taxonomy links — gosec and others put CWE here rather than in tags."""
    out = set()
    for rel in (rule.get("relationships") or []):
        target = rel.get("target") or {}
        component = (target.get("toolComponent") or {}).get("name") or ""
        if "cwe" in component.lower():
            ident = target.get("id") or ""
            digits = re.sub(r"\D", "", str(ident))
            if digits:
                out.add(f"CWE-{int(digits)}")
    return out


def pick_title(short, message, rule_id):
    """Choose the human-readable half of a finding.

    Several tools put a rule identifier in shortDescription — Semgrep's is
    literally "Semgrep Finding: python.flask.security...", which is useless as a
    title and, worse, makes two tools describing one defect look unrelated to the
    title-similarity comparison in correlation.
    """
    s = (short or "").strip()
    if s.lower().startswith("semgrep finding:"):
        s = ""
    # A "description" with no spaces is an identifier, not a sentence.
    if s and " " not in s:
        s = ""
    return (s or (message or "").strip() or rule_id).split("\n")[0][:220]


def relpath(p):
    """Normalise a path to be repository-relative.

    Tools report the same file in several forms — `file:///src/src/app.py`,
    `/src/src/app.py`, `src/app.py`. They must all reduce to `src/app.py` or
    correlation silently fails: findings on one file land in two different
    buckets and never get compared.

    Only the absolute container mount prefix is stripped. Stripping a bare
    leading `src/` would also eat a repository's own top-level `src/` directory,
    which is exactly the bug this replaced.
    """
    if not p:
        return ""
    p = str(p)
    if p.startswith("file://"):
        p = urllib.parse.unquote(p[len("file://"):])
    if p == "/src":
        return ""
    if p.startswith("/src/"):
        p = p[len("/src/"):]
    p = re.sub(r"^\./", "", p)
    return p.lstrip("/")


def read_json(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read().strip()
        if not text:
            return None
        return json.loads(text)
    except Exception as exc:  # noqa: BLE001 - a broken tool file must not kill the run
        warn(f"could not parse {os.path.basename(path)}: {exc}")
        return None


def warn(msg):
    print(f"  ! {msg}", file=sys.stderr)


def new_finding(tool, **kw):
    """One finding, in the schema both kits share.

    The location fields are the only part that differs by kind, and even they
    overlap deliberately: a dynamic finding sets `host` and `url` and *also*
    sets `file` to whatever should appear in the report's Location column, so
    every renderer and the SARIF writer work on either kind without branching.
    """
    f = {
        "tool": tool,
        "category": CATEGORY_OF_TOOL.get(tool, "sast"),
        "rule_id": "", "title": "", "description": "",
        "severity": "medium",
        # location — static
        "file": "", "start_line": 0, "end_line": 0,
        # location — dynamic
        "host": "", "url": "",
        # identity
        "cwe": [], "cve": [], "ghsa": [], "package": None,
        # evidence and repair
        "fix": "", "help_uri": "", "snippet": "", "extra": {},
        "evidence": [], "request": "", "response": "", "repro": "",
        "remediation": "",
        "cvss_vector": "", "cvss_score": None,
        "refs": [],
    }
    f.update(kw)
    if f["cvss_score"] is None and f["cvss_vector"]:
        f["cvss_score"] = cvss3_base_score(f["cvss_vector"])
    return f


# ---------------------------------------------------------------------------
# parsers
# ---------------------------------------------------------------------------

def parse_sarif(doc, tool):
    """Generic SARIF 2.1.0 reader, used for eight of the tools."""
    findings = []
    for run in doc.get("runs", []) or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        rules_by_id, rules_by_idx = {}, []
        for rule in driver.get("rules", []) or []:
            rules_by_idx.append(rule)
            if rule.get("id"):
                rules_by_id[rule["id"]] = rule

        for res in run.get("results", []) or []:
            rid = res.get("ruleId") or ""
            rule = rules_by_id.get(rid)
            if rule is None:
                idx = res.get("ruleIndex")
                if isinstance(idx, int) and 0 <= idx < len(rules_by_idx):
                    rule = rules_by_idx[idx]
            rule = rule or {}
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}

            if tool == "psalm":
                # Psalm also reports type-checking notes, which are not findings
                # here; only what it tags as a security issue is kept. And it
                # identifies rules by number, so the readable name replaces it.
                if "security" not in (props.get("tags") or []):
                    continue
                rid = rule.get("name") or rid

            sev = sev_from_cvss(props.get("security-severity"))
            if sev is None:
                sev = norm_sev(
                    props.get("severity")
                    or props.get("problem.severity")
                    or res.get("level")
                    or (rule.get("defaultConfiguration") or {}).get("level")
                )

            msg = (res.get("message") or {}).get("text") or ""
            short = (rule.get("shortDescription") or {}).get("text") or ""
            full = (rule.get("fullDescription") or {}).get("text") or ""
            help_text = (rule.get("help") or {}).get("text") or ""

            path, sline, eline, snippet = "", 0, 0, ""
            locs = res.get("locations") or []
            if locs:
                phys = (locs[0].get("physicalLocation") or {})
                path = relpath((phys.get("artifactLocation") or {}).get("uri"))
                reg = phys.get("region") or {}
                sline = int(reg.get("startLine") or 0)
                eline = int(reg.get("endLine") or sline or 0)
                snippet = ((reg.get("snippet") or {}).get("text") or "")[:400]

            cves, ghsas = extract_ids(rid, msg, short, full, help_text, props)

            cwes = set(extract_cwes(rid, props.get("tags"), short, full, help_text, msg))
            cwes |= cwes_from_relationships(rule)
            if not cwes and tool == "bandit":
                mapped = BANDIT_CWE.get(rid.upper())
                if mapped:
                    cwes.add(f"CWE-{mapped}")
            if not cwes and tool == "psalm":
                mapped = PSALM_CWE.get(rid)
                if mapped:
                    cwes.add(f"CWE-{mapped}")
            if not cwes and tool == "pmd":
                mapped = PMD_CWE.get(rid)
                if mapped:
                    cwes.add(f"CWE-{mapped}")
            # PMD's priority says how important a rule is to its authors, not how
            # exploitable a hit is, and it maps priorities 1-2 to "error" (high).
            # It is the least precise tool here; it does not get to claim high.
            if tool == "pmd" and sev in ("critical", "high"):
                sev = "medium"
            inferred = False
            if not cwes:
                cwes = infer_cwe(rid, short, msg)
                inferred = bool(cwes)

            findings.append(new_finding(
                tool,
                rule_id=rid,
                title=pick_title(short, msg, rid),
                description=(msg or full or short).strip()[:2000],
                severity=sev,
                file=path, start_line=sline, end_line=eline,
                cwe=sorted(cwes, key=lambda c: int(c.split("-")[1])),
                cve=cves, ghsa=ghsas,
                help_uri=rule.get("helpUri") or res.get("hostedViewerUri") or "",
                snippet=snippet,
                extra={"tags": props.get("tags") or [], "cwe_inferred": inferred},
            ))
    return findings


def parse_trivy(doc, tool="trivy"):
    findings = []
    for result in doc.get("Results", []) or []:
        target = relpath(result.get("Target") or "")

        for v in result.get("Vulnerabilities", []) or []:
            cvss_score = None
            for vendor in (v.get("CVSS") or {}).values():
                for key in ("V3Score", "V4Score", "V2Score"):
                    if vendor.get(key) is not None:
                        cvss_score = max(cvss_score or 0, float(vendor[key]))
            sev = sev_from_cvss(cvss_score) or norm_sev(v.get("Severity"))
            vid = v.get("VulnerabilityID") or ""
            cves, ghsas = extract_ids(vid, v.get("References"))
            findings.append(new_finding(
                tool, category="sca",
                rule_id=vid,
                title=f"{v.get('PkgName')} {v.get('InstalledVersion')} — {vid}",
                description=(v.get("Description") or v.get("Title") or "")[:2000],
                severity=sev,
                file=relpath(v.get("PkgPath") or target),
                start_line=0, end_line=0,
                cwe=[c.upper() for c in (v.get("CweIDs") or [])],
                cve=cves, ghsa=ghsas,
                package={
                    "name": v.get("PkgName"),
                    "version": v.get("InstalledVersion"),
                    "ecosystem": result.get("Type"),
                    "fixed": v.get("FixedVersion") or "",
                },
                fix=v.get("FixedVersion") or "",
                help_uri=v.get("PrimaryURL") or "",
                extra={"cvss": cvss_score},
            ))

        for m in result.get("Misconfigurations", []) or []:
            loc = m.get("CauseMetadata") or {}
            findings.append(new_finding(
                tool, category="iac",
                rule_id=m.get("ID") or "",
                title=(m.get("Title") or m.get("ID") or "")[:220],
                description=(m.get("Description") or m.get("Message") or "")[:2000],
                severity=norm_sev(m.get("Severity")),
                file=target,
                start_line=int(loc.get("StartLine") or 0),
                end_line=int(loc.get("EndLine") or 0),
                fix=(m.get("Resolution") or "")[:500],
                help_uri=m.get("PrimaryURL") or "",
            ))

        for s in result.get("Secrets", []) or []:
            findings.append(new_finding(
                tool, category="secrets",
                rule_id=s.get("RuleID") or "",
                title=f"Secret: {s.get('Title') or s.get('RuleID')}",
                description=(s.get("Match") or "")[:400],
                severity=norm_sev(s.get("Severity"), "high"),
                file=target,
                start_line=int(s.get("StartLine") or 0),
                end_line=int(s.get("EndLine") or 0),
                snippet=(s.get("Match") or "")[:400],
            ))

        for lic in result.get("Licenses", []) or []:
            findings.append(new_finding(
                tool, category="license",
                rule_id=lic.get("Name") or "",
                title=f"Licence {lic.get('Name')} in {lic.get('PkgName') or target}",
                description=f"Category: {lic.get('Category')}",
                severity=norm_sev(lic.get("Severity"), "low"),
                file=relpath(lic.get("FilePath") or target),
                package={"name": lic.get("PkgName"), "version": "",
                         "ecosystem": result.get("Type"), "fixed": ""},
            ))
    return findings


def parse_grype(doc, tool="grype"):
    findings = []
    for m in doc.get("matches", []) or []:
        vuln = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        vid = vuln.get("id") or ""

        cvss_score = None
        for entry in (vuln.get("cvss") or []):
            metrics = entry.get("metrics") or {}
            if metrics.get("baseScore") is not None:
                cvss_score = max(cvss_score or 0, float(metrics["baseScore"]))
        sev = sev_from_cvss(cvss_score) or norm_sev(vuln.get("severity"))

        related = m.get("relatedVulnerabilities") or []
        cves, ghsas = extract_ids(vid, [r.get("id") for r in related])

        locations = art.get("locations") or []
        path = relpath(locations[0].get("path")) if locations else ""
        fix_versions = ((vuln.get("fix") or {}).get("versions") or [])

        findings.append(new_finding(
            tool, category="sca",
            rule_id=vid,
            title=f"{art.get('name')} {art.get('version')} — {vid}",
            description=(vuln.get("description")
                         or (related[0].get("description") if related else "") or "")[:2000],
            severity=sev,
            file=path,
            cve=cves, ghsa=ghsas,
            package={"name": art.get("name"), "version": art.get("version"),
                     "ecosystem": art.get("type"),
                     "fixed": ", ".join(fix_versions)},
            fix=", ".join(fix_versions),
            help_uri=vuln.get("dataSource") or "",
            extra={"cvss": cvss_score, "fix_state": (vuln.get("fix") or {}).get("state")},
        ))
    return findings


def parse_osv(doc, tool="osv"):
    findings = []
    for result in doc.get("results", []) or []:
        src = relpath(((result.get("source") or {}).get("path")) or "")
        for pkg_entry in result.get("packages", []) or []:
            pkg = pkg_entry.get("package") or {}

            # `groups` carries OSV's own max severity per alias cluster.
            group_sev = {}
            for grp in pkg_entry.get("groups", []) or []:
                gs = sev_from_cvss(grp.get("max_severity"))
                for ident in grp.get("ids", []) or []:
                    if gs:
                        group_sev[ident] = gs

            for v in pkg_entry.get("vulnerabilities", []) or []:
                vid = v.get("id") or ""
                aliases = v.get("aliases") or []

                sev = group_sev.get(vid)
                if sev is None:
                    score = None
                    for s in v.get("severity", []) or []:
                        # CVSS vector strings, not numbers — only usable if the
                        # database also supplied a numeric elsewhere.
                        if isinstance(s.get("score"), (int, float)):
                            score = max(score or 0, float(s["score"]))
                    sev = sev_from_cvss(score) or norm_sev(
                        (v.get("database_specific") or {}).get("severity"))

                fixed = ""
                for aff in v.get("affected", []) or []:
                    for rng in aff.get("ranges", []) or []:
                        for ev in rng.get("events", []) or []:
                            if ev.get("fixed"):
                                fixed = ev["fixed"]
                cves, ghsas = extract_ids(vid, aliases)

                findings.append(new_finding(
                    tool, category="sca",
                    rule_id=vid,
                    title=f"{pkg.get('name')} {pkg.get('version')} — {vid}",
                    description=(v.get("summary") or v.get("details") or "")[:2000],
                    severity=sev,
                    file=src,
                    cve=cves, ghsa=ghsas,
                    package={"name": pkg.get("name"), "version": pkg.get("version"),
                             "ecosystem": pkg.get("ecosystem"), "fixed": fixed},
                    fix=fixed,
                    help_uri=f"https://osv.dev/vulnerability/{vid}" if vid else "",
                ))
    return findings


def parse_shellcheck(doc, tool="shellcheck"):
    """ShellCheck's `-f json1`: {"comments": [{file, line, endLine, level, code,
    message, ...}]}. Plain `-f json` is a bare list of the same objects, which is
    accepted too."""
    comments = doc.get("comments") if isinstance(doc, dict) else doc
    findings = []
    for c in comments or []:
        if not isinstance(c, dict):
            continue
        code = c.get("code")
        rid = f"SC{code}" if code else ""
        msg = str(c.get("message") or "").strip()
        sline = int(c.get("line") or 0)
        cwe = SHELLCHECK_CWE.get(code)
        findings.append(new_finding(
            tool,
            rule_id=rid,
            title=msg[:120] or rid,
            description=f"{rid}: {msg}" if rid else msg,
            severity=("medium" if cwe and str(c.get("level") or "").lower() == "warning"
                      else SHELLCHECK_SEV.get(str(c.get("level") or "").lower(), "low")),
            file=relpath(c.get("file")),
            start_line=sline, end_line=int(c.get("endLine") or sline),
            cwe=[f"CWE-{cwe}"] if cwe else [],
            help_uri=f"https://www.shellcheck.net/wiki/{rid}" if rid else "",
        ))
    return findings


def parse_trufflehog(lines, tool="trufflehog"):
    findings = []
    for raw in lines:
        raw = raw.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not rec.get("DetectorName"):
            continue

        meta = (((rec.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {})
        verified = bool(rec.get("Verified"))
        secret = rec.get("Raw") or rec.get("RawV2") or ""
        digest = hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:16]

        findings.append(new_finding(
            tool, category="secrets",
            rule_id=rec.get("DetectorName") or "",
            title=f"Secret: {rec.get('DetectorName')}" + (" (verified live)" if verified else ""),
            description=("Credential verified as active by the provider."
                         if verified else
                         "Candidate credential — not verified against the provider."),
            severity="critical" if verified else "high",
            file=relpath(meta.get("file")),
            start_line=int(meta.get("line") or 0),
            end_line=int(meta.get("line") or 0),
            snippet=f"<redacted:{digest}>",
            extra={"verified": verified, "secret_digest": digest,
                   "detector_type": rec.get("DetectorType")},
        ))
    return findings


# ---------------------------------------------------------------------------
# dynamic parsers (dastkit)
# ---------------------------------------------------------------------------
# One reader per tool, each turning a live scanner's native output into the same
# finding schema the static parsers above produce. Two things hold for all of
# them:
#
#   * A parser never invents severity. Where the tool graded the finding, that
#     grade is normalised and kept; where it did not — nmap NSE output, a Nikto
#     message, a raw SMTP transcript — the reading is done by a named function,
#     so the judgement sits in one visible place instead of being scattered.
#   * Everything the tool observed is carried through: the matched location, the
#     extracted values, the request and the response, and the command that
#     reproduces it. A dynamic finding that cannot be re-checked by hand is not
#     worth reporting, and the evidence is what makes that possible.

_HOSTNAME_RE = re.compile(
    r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def _trunc(value, limit):
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[:limit] + "\n... [truncated]"


def _strip_tags(text):
    """ZAP writes HTML in its description and solution fields."""
    return re.sub(r"<[^>]+>", " ", str(text or "")).replace("&nbsp;", " ").strip()


def _ids(value, prefix=""):
    """Normalise a tool's CVE/CWE field — string, list or absent — to a list."""
    if not value:
        return []
    items = value if isinstance(value, list) else [value]
    out = []
    for item in items:
        text = str(item).strip().upper()
        if not text:
            continue
        if prefix and not text.startswith(prefix):
            digits = re.sub(r"\D", "", text)
            if not digits:
                continue
            text = prefix + digits
        if text not in out:
            out.append(text)
    return out


def _host_of(url):
    """The host part of a URL, or the value unchanged if it is already a host."""
    text = str(url or "")
    if "//" in text:
        text = text.split("//", 1)[1]
    text = text.split("/", 1)[0]
    return text.split("@")[-1]


def dyn_finding(tool, category, severity, title, host, **kw):
    """A dynamic finding, with the location fields filled consistently.

    `url` is the exact thing that was tested and `host` the system it belongs
    to; `file` is set from whichever is more specific, because that is the
    column a reader scans down and it is what the shared renderers read.
    """
    url = kw.pop("url", "")
    evidence = [e for e in (_trunc(x, 400) for x in kw.pop("evidence", []) or [])
                if e.strip()]
    refs = [r for r in kw.pop("refs", []) or [] if str(r).startswith("http")]
    return new_finding(
        tool,
        category=category,
        severity=norm_sev(severity, "info"),
        title=_trunc(title, 300),
        host=host or "",
        url=url or "",
        file=url or host or "",
        description=_trunc(kw.pop("description", ""), 2000),
        evidence=evidence[:500],
        request=_trunc(kw.pop("request", ""), 3500),
        response=_trunc(kw.pop("response", ""), 3500),
        repro=_trunc(kw.pop("repro", ""), 1200),
        remediation=_trunc(kw.pop("remediation", ""), 1500),
        refs=refs,
        **kw)


class DynamicScan:
    """Everything a dastkit scan directory holds, read once.

    `meta.env` and `tasks.tsv` are the scan's own record of what it set out to
    do and how each task ended. Both are needed before the raw files can be
    interpreted: a domain-level finding has no host of its own, and a tool that
    never ran is not the same as one that found nothing.
    """

    def __init__(self, results_dir):
        self.dir = results_dir
        self.raw_dir = os.path.join(results_dir, "raw")
        self.meta = {}
        self.tasks = []

    # -- scan state --------------------------------------------------------
    def load_meta(self):
        path = os.path.join(self.dir, "meta.env")
        if not os.path.isfile(path):
            return self.meta
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                self.meta[key.strip()] = value.strip().strip('"')
        return self.meta

    def load_tasks(self):
        path = os.path.join(self.dir, "tasks.tsv")
        if not os.path.isfile(path):
            return self.tasks
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 4:
                    continue
                # Column 4 is the tool id an operator recognises; column 9 is
                # the name its findings arrive under. They differ wherever one
                # program covers several scopes — three of these tasks are nmap
                # — and the health table has to roll up by the second or a
                # working tool shows as contributing nothing.
                self.tasks.append({
                    "id": parts[0], "status": parts[1], "scope": parts[2],
                    "tool": parts[3],
                    "host": parts[4] if len(parts) > 4 else "",
                    "log": parts[7] if len(parts) > 7 else "",
                    "reports_as": parts[8] if len(parts) > 8 else parts[3],
                })
        return self.tasks

    @property
    def domain(self):
        return self.meta.get("DOMAIN") or self.meta.get("TARGET") or ""

    def raw(self, pattern):
        return sorted(glob.glob(os.path.join(self.raw_dir, pattern)))

    # -- file helpers ------------------------------------------------------
    @staticmethod
    def _json(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read().strip()
            return json.loads(text) if text else None
        except (OSError, ValueError) as exc:
            warn("could not parse %s: %s" % (os.path.basename(path), exc))
            return None

    @staticmethod
    def _text(path):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return ""

    # -- web ---------------------------------------------------------------
    def parse_nuclei(self, path):
        out = []
        for line in self._text(path).splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            info = doc.get("info") or {}
            classification = info.get("classification") or {}
            url = doc.get("matched-at") or doc.get("matched") or doc.get("url") or ""
            refs = list(info.get("reference") or [])
            if doc.get("template-url"):
                refs.append(doc["template-url"])
            out.append(dyn_finding(
                "nuclei", "web", info.get("severity"),
                "%s [%s]" % (info.get("name") or "unknown", doc.get("template-id") or "?"),
                doc.get("host") or _host_of(url),
                url=url,
                rule_id=doc.get("template-id") or "",
                description=info.get("description") or doc.get("type") or "",
                evidence=doc.get("extracted-results") or [],
                request=doc.get("request", ""),
                response=doc.get("response", ""),
                repro=doc.get("curl-command", ""),
                cve=_ids(classification.get("cve-id"), "CVE-"),
                cwe=_ids(classification.get("cwe-id"), "CWE-"),
                cvss_vector=classification.get("cvss-metrics", "") or "",
                refs=refs,
                remediation=info.get("remediation") or remediation_for(
                    doc.get("template-id", ""), info.get("tags"))))
        return out

    @staticmethod
    def _zap_alerts(doc):
        if isinstance(doc, list):
            return doc
        if not isinstance(doc, dict):
            return []
        for key in ("alert", "alerts"):
            if isinstance(doc.get(key), list):
                return doc[key]
        sites = doc.get("site")
        if isinstance(sites, list):
            found = []
            for site in sites:
                if isinstance(site, dict) and isinstance(site.get("alerts"), list):
                    found.extend(site["alerts"])
            return found
        return []

    def parse_zap(self, path):
        doc = self._json(path)
        if doc is None:
            return []
        base = os.path.basename(path)
        match = re.match(r"zap-(.*?)(-\d+|-api)?\.json$", base)
        host_hint = match.group(1) if match else ""
        # riskcode is ZAP's own scale, and the only grading it offers.
        risk_to_sev = {0: "info", 1: "low", 2: "medium", 3: "high"}
        out = []
        for alert in self._zap_alerts(doc):
            if not isinstance(alert, dict):
                continue
            try:
                risk = int(alert.get("riskcode", alert.get("risk", 0)))
            except (TypeError, ValueError):
                risk = 0
            instances = alert.get("instances") or []
            url = request = response = ""
            if instances and isinstance(instances[0], dict):
                first = instances[0]
                url = first.get("uri", "") or ""
                request = (first.get("request-header", "") or "") + \
                          (first.get("request-body", "") or "")
                response = first.get("response-header", "") or ""
            url = url or alert.get("url", "")
            evidence = alert.get("evidence") or alert.get("param") or ""
            solution = _strip_tags(alert.get("solution", ""))
            out.append(dyn_finding(
                "zap", "web", risk_to_sev.get(risk, "info"),
                alert.get("name") or "unknown alert",
                _host_of(url) or host_hint,
                url=url,
                rule_id=str(alert.get("pluginid") or ""),
                description=_strip_tags(alert.get("desc") or alert.get("description") or ""),
                evidence=[evidence] if evidence else [],
                request=request,
                response=response,
                cwe=_ids(alert.get("cweid"), "CWE-"),
                refs=[r for r in re.split(r"\s+", alert.get("reference") or "")
                      if r.startswith("http")],
                remediation=solution or remediation_for(alert.get("name", ""))))
        return out

    # Nikto grades nothing, so its message text is read here. The order is the
    # point: a message naming an injection class outranks one naming an outdated
    # component, which outranks a bare disclosure.
    _NIKTO_BANDS = [
        ("medium", ("sql", "injection", "xss", "traversal", "remote code", "rce",
                    "shellshock", "deserial")),
        ("medium", ("outdated", "vulnerable", "cve-", "osvdb", "end of life", "eol")),
        ("low", ("disclos", "exposed", "backup", "default", "index of",
                 "directory indexing", "phpinfo", ".git", "admin", "config")),
    ]

    @classmethod
    def _nikto_sev(cls, message):
        text = (message or "").lower()
        for severity, keywords in cls._NIKTO_BANDS:
            if any(k in text for k in keywords):
                return severity
        return "info"

    def parse_nikto(self, path):
        doc = self._json(path)
        if doc is None:
            return []
        out = []
        for entry in (doc if isinstance(doc, list) else [doc]):
            if not isinstance(entry, dict):
                continue
            host = entry.get("host", "")
            port = entry.get("port", "")
            where = ("%s:%s" % (host, port)) if port else host
            for item in entry.get("vulnerabilities") or []:
                if not isinstance(item, dict):
                    continue
                message = item.get("msg", "")
                out.append(dyn_finding(
                    "nikto", "web", self._nikto_sev(message),
                    "%s [nikto %s]" % (_trunc(message, 160) or "finding",
                                       item.get("id", "")),
                    host,
                    url="%s%s" % (where, item.get("url", "")),
                    rule_id=str(item.get("id") or ""),
                    description=message,
                    evidence=["%s %s%s" % (item.get("method", "GET"), where,
                                           item.get("url", ""))],
                    refs=[r for r in re.split(r"\s+", item.get("references") or "")
                          if r.startswith("http")],
                    remediation=remediation_for(message)))
        return out

    @staticmethod
    def _whatweb_json(path):
        """WhatWeb's --log-json is not always valid JSON: a run cut short by the
        timeout leaves the opening '[' without its closing ']', and a redirect can
        leave several objects with stray commas. Recover every complete object."""
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read().strip()
        except OSError as exc:
            warn("could not read %s: %s" % (os.path.basename(path), exc))
            return None
        if not text:
            return None
        try:
            return json.loads(text)
        except ValueError:
            pass
        dec, i, objs = json.JSONDecoder(), 0, []
        while i < len(text):
            if text[i] in " \t\r\n,[]":
                i += 1
                continue
            try:
                obj, i = dec.raw_decode(text, i)
            except ValueError:
                break  # truncated final object: keep what was complete
            objs.append(obj)
        if not objs:
            name = os.path.basename(path)
            if not text.strip(" \t\r\n,[]"):
                # Just '[': WhatWeb opened its log and was stopped (timeout, or the
                # target never answered) before it wrote a single result.
                warn("%s holds no result: WhatWeb got no answer from the target "
                     "before it stopped (timeout or blocked)" % name)
            else:
                warn("could not parse %s: no JSON object found, file starts with %r"
                     % (name, text[:80]))
            return None
        return objs

    def parse_whatweb(self, path):
        doc = self._whatweb_json(path)
        if doc is None:
            return []
        out = []
        for entry in (doc if isinstance(doc, list) else [doc]):
            if not isinstance(entry, dict):
                continue
            plugins = entry.get("plugins") or {}
            components = []
            for name in sorted(plugins):
                info = plugins[name] or {}
                values = info.get("version") or info.get("string") or []
                components.append("%s: %s" % (name, ", ".join(str(v) for v in values))
                                  if values else name)
            target = entry.get("target", "")
            out.append(dyn_finding(
                "whatweb", "web", "info",
                "Technology fingerprint (%d components)" % len(plugins),
                _host_of(target), url=target, rule_id="fingerprint",
                description="HTTP %s. The detected stack, as context for manual review "
                            "and for version-based advisory lookup."
                            % entry.get("http_status", "?"),
                evidence=components,
                remediation="Informational fingerprint. Reduce version disclosure where "
                            "feasible, and cross-check the detected component versions "
                            "against published advisories."))
        return out

    def parse_wafw00f(self, path):
        doc = self._json(path)
        if doc is None:
            return []
        out = []
        for entry in (doc if isinstance(doc, list) else [doc]):
            if not isinstance(entry, dict):
                continue
            url = entry.get("url", "")
            if entry.get("detected"):
                firewall = entry.get("firewall", "unknown")
                out.append(dyn_finding(
                    "wafw00f", "web", "info", "WAF/CDN detected: %s" % firewall,
                    _host_of(url), url=url, rule_id="waf-detected",
                    description="A web application firewall or CDN was fingerprinted in "
                                "front of the target. It can block or alter probes, so "
                                "application-layer findings from the other web tools are "
                                "a lower bound rather than a complete picture.",
                    evidence=["Firewall: %s" % firewall,
                              "Vendor: %s" % entry.get("manufacturer", "?")],
                    remediation="Confirm the WAF is in blocking rather than monitor mode "
                                "and tuned for this application. It is a mitigating "
                                "control, not a fix for anything behind it."))
            else:
                out.append(dyn_finding(
                    "wafw00f", "web", "info", "No WAF/CDN detected", _host_of(url),
                    url=url, rule_id="waf-absent",
                    description="No web application firewall was fingerprinted in front "
                                "of the target, so the other web tools reached the "
                                "application directly.",
                    remediation="Consider a WAF or CDN as a defence-in-depth control for "
                                "an internet-facing application."))
        return out

    # -- email -------------------------------------------------------------
    @staticmethod
    def _testssl_sev(code):
        """testssl.sh grades its own findings; an ungraded line is not a finding."""
        text = str(code or "").lower()
        for severity in ("critical", "high", "medium", "low"):
            if severity in text:
                return severity
        return None

    def parse_testssl(self, path):
        doc = self._json(path)
        if doc is None:
            return []
        out = []
        for entry in (doc if isinstance(doc, list) else [doc]):
            if not isinstance(entry, dict):
                continue
            host = entry.get("host", "")
            port = entry.get("port", "")
            where = ("%s:%s" % (host, port)) if port else host
            for result in entry.get("results", []) or []:
                severity = self._testssl_sev(result.get("code") or result.get("severity"))
                if severity is None:
                    continue
                out.append(dyn_finding(
                    "testssl.sh", "email", severity,
                    "TLS: %s" % _trunc(result.get("id") or result.get("result")
                                       or "see evidence", 200),
                    host, url=where, rule_id=str(result.get("id") or ""),
                    description="service %s - %s" % (entry.get("name", ""),
                                                     entry.get("tls_protocol", "")),
                    evidence=[result.get("finding") or result.get("result", "")],
                    cve=_ids(result.get("cve"), "CVE-"),
                    cwe=_ids(result.get("cwe"), "CWE-"),
                    refs=["https://testssl.sh/"],
                    remediation=remediation_for(
                        result.get("id") or result.get("result", ""))))
        return out

    # -- tls ---------------------------------------------------------------
    @staticmethod
    def _tls_expiry(text):
        """Days until a certificate's notAfter, or None when it cannot be read."""
        try:
            end = _dt.datetime.strptime(str(text).strip(), "%b %d %H:%M:%S %Y %Z")
        except ValueError:
            return None
        now = _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)
        return (end - now).days

    def parse_tlspqc(self, path):
        """tlsprobe's JSON: one document per TLS port, every fact observed."""
        doc = self._json(path)
        if not isinstance(doc, dict):
            return []
        host = doc.get("host", "")
        port = doc.get("port", "")
        where = ("%s:%s" % (host, port)) if port else host
        mode = doc.get("starttls") or ""
        service = "%s%s" % (port, " (STARTTLS %s)" % mode if mode else "")

        def finding(severity, title, rule, **kw):
            kw.setdefault("refs", [])
            return dyn_finding("tlspqc", "tls", severity, title, host, url=where,
                               rule_id=rule, **kw)

        if not doc.get("tls"):
            return [finding(
                "info", "TLS handshake did not complete", "tls-no-handshake",
                description="The port was reported open but no TLS session could be "
                            "established on %s, so nothing about its TLS or "
                            "post-quantum posture could be observed." % service,
                evidence=doc.get("errors") or ["no answer"])]

        out = []
        default = doc.get("default") or {}
        protocols = {p.get("name"): p for p in doc.get("protocols", []) or []}
        supported = [n for n, p in protocols.items() if p.get("supported")]
        accepted = {}
        for g in doc.get("groups", []) or []:
            if g.get("accepted"):
                accepted.setdefault(g.get("kind"), []).append(g.get("name"))
        hybrid, pure = accepted.get("hybrid", []), accepted.get("pure", [])
        pq = hybrid + pure
        chosen = default.get("group") or ""
        chosen_pq = chosen in pq

        # -- the question this tool exists for: is the key exchange quantum-safe
        if "TLSv1.3" not in supported:
            out.append(finding(
                "low", "TLS 1.3 not supported: post-quantum key exchange impossible",
                "tls13-absent",
                description="Post-quantum key exchange (ML-KEM) is defined only for "
                            "TLS 1.3. This endpoint does not negotiate it, so every "
                            "session on %s relies on classical key exchange alone and "
                            "recorded traffic could be decrypted by a future quantum "
                            "computer (harvest now, decrypt later)." % service,
                evidence=["Protocols supported: %s" % (", ".join(supported) or "none")],
                remediation="Enable TLS 1.3, then a hybrid ML-KEM group such as "
                            "X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, or a "
                            "CDN/load balancer that offers it).",
                refs=[FIPS_203[1], RFC_TLS13[1]]))
        elif not pq:
            out.append(finding(
                "low", "No post-quantum key exchange offered",
                "pqc-kex-absent",
                description="TLS 1.3 is supported, but none of the hybrid or pure "
                            "ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, "
                            "SecP384r1MLKEM1024, MLKEM768/1024) was accepted on %s. "
                            "Sessions use classical key exchange only (negotiated: %s), "
                            "so traffic recorded today could be decrypted by a future "
                            "quantum computer (harvest now, decrypt later)."
                            % (service, chosen or "unknown"),
                evidence=["Accepted groups: %s" % (
                    ", ".join(accepted.get("classical", [])) or "none"),
                    "Negotiated by a client offering every group: %s" % (chosen or "?")],
                remediation="Enable a hybrid post-quantum group, preferred first, e.g. "
                            "X25519MLKEM768:X25519 (nginx/Apache with OpenSSL 3.5+, "
                            "Go 1.24+, or the CDN's post-quantum setting). Keep the "
                            "classical group as a fallback for older clients.",
                refs=[FIPS_203[1], TLS_HYBRID_MLKEM[1]]))
        elif not chosen_pq:
            out.append(finding(
                "low", "Post-quantum key exchange supported but not preferred",
                "pqc-kex-not-preferred",
                description="The server accepts %s on %s but, given a client that "
                            "offers everything, chose the classical group %s. Clients "
                            "that list a classical group first never get post-quantum "
                            "protection." % (", ".join(pq), service, chosen or "?"),
                evidence=["Accepted post-quantum groups: %s" % ", ".join(pq),
                          "Negotiated: %s" % (chosen or "?")],
                remediation="Put the hybrid ML-KEM group first in the server's group "
                            "preference list (for nginx: ssl_ecdh_curve "
                            "X25519MLKEM768:X25519) or enable server-side group "
                            "preference.",
                refs=[TLS_HYBRID_MLKEM[1]]))
        else:
            out.append(finding(
                "info", "Post-quantum key exchange in use: %s" % chosen,
                "pqc-kex-supported",
                description="The server negotiates a post-quantum key exchange on %s "
                            "when the client offers one, so sessions from such clients "
                            "are protected against harvest-now-decrypt-later." % service,
                evidence=["Negotiated: %s" % chosen,
                          "Accepted post-quantum groups: %s" % ", ".join(pq),
                          "Accepted classical groups: %s" % (
                              ", ".join(accepted.get("classical", [])) or "none")],
                refs=[FIPS_203[1], TLS_HYBRID_MLKEM[1]]))
        if pure and not hybrid:
            out.append(finding(
                "info", "Pure ML-KEM accepted without a hybrid group",
                "pqc-kex-pure-only",
                description="Only standalone ML-KEM groups are accepted. Browsers and "
                            "most libraries offer the hybrid X25519MLKEM768, so they "
                            "would fall back to classical key exchange.",
                evidence=["Accepted: %s" % ", ".join(pure)],
                refs=[TLS_HYBRID_MLKEM[1]]))

        # -- protocol hygiene
        legacy = [n for n in ("TLSv1.0", "TLSv1.1") if n in supported]
        if legacy:
            out.append(finding(
                "medium", "Deprecated TLS versions enabled: %s" % ", ".join(legacy),
                "legacy-protocols", cwe=["CWE-327"],
                description="TLS 1.0 and 1.1 were deprecated by RFC 8996 and lack "
                            "modern AEAD ciphers and forward-secrecy guarantees. "
                            "%s accepted a handshake on %s." % (", ".join(legacy), service),
                evidence=["%s: %s" % (n, protocols[n].get("cipher") or "negotiated")
                          for n in legacy],
                remediation="Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.",
                refs=[RFC_TLS_LEGACY[1]]))

        # -- certificate
        cert = doc.get("certificate") or {}
        if cert:
            ktype = cert.get("key_type") or ""
            kdesc = ktype + (" %s-bit" % cert["key_bits"] if cert.get("key_bits")
                             else " %s" % cert["curve"] if cert.get("curve") else "")
            sigalg = cert.get("signature_algorithm") or ""
            evidence = ["Subject: %s" % cert.get("subject", ""),
                        "Issuer: %s" % cert.get("issuer", ""),
                        "Key: %s" % kdesc, "Signature: %s" % sigalg,
                        "Valid until: %s" % cert.get("not_after", "?")]
            if cert.get("post_quantum"):
                out.append(finding(
                    "info", "Post-quantum certificate: %s" % kdesc, "cert-pq",
                    description="The server certificate itself uses a post-quantum "
                                "signature algorithm.", evidence=evidence))
            else:
                out.append(finding(
                    "info", "Certificate is classical (%s), not quantum-safe" % kdesc,
                    "cert-classical",
                    description="The certificate key and signature (%s, %s) can be "
                                "forged by a sufficiently large quantum computer. This "
                                "is expected today: post-quantum certificates are not "
                                "yet issued by public CAs, and authentication is only "
                                "at risk once such a computer exists, unlike the key "
                                "exchange, which is at risk from recording now."
                                % (kdesc, sigalg),
                    evidence=evidence,
                    remediation="No action needed yet. Plan for crypto-agility: keep "
                                "certificate lifetimes short and automate renewal so "
                                "that post-quantum certificates can be rolled out "
                                "when CAs offer them."))
            bits = cert.get("key_bits")
            if bits and ktype.upper() == "RSA" and bits < 2048:
                out.append(finding(
                    "high", "Weak certificate key: RSA %s-bit" % bits, "cert-weak-key",
                    cwe=["CWE-326"],
                    description="An RSA key under 2048 bits can be factored with "
                                "modest resources.", evidence=evidence,
                    remediation="Reissue the certificate with an RSA key of at "
                                "least 2048 bits, or an ECDSA P-256 key."))
            if re.search(r"(?i)sha-?1|md5|md2", sigalg):
                out.append(finding(
                    "medium", "Certificate signed with a weak hash: %s" % sigalg,
                    "cert-weak-signature", cwe=["CWE-328"],
                    description="SHA-1 and MD5 signatures can be forged by collision "
                                "attacks.", evidence=evidence,
                    remediation="Reissue the certificate signed with SHA-256 or "
                                "stronger."))
            days = self._tls_expiry(cert.get("not_after"))
            if days is not None and days < 0:
                out.append(finding(
                    "high", "Certificate expired %d days ago" % -days, "cert-expired",
                    cwe=["CWE-298"], evidence=evidence,
                    description="Clients will refuse or warn on this certificate.",
                    remediation="Renew the certificate and automate renewal."))
            elif days is not None and days < 30:
                out.append(finding(
                    "low", "Certificate expires in %d days" % days, "cert-expiring",
                    evidence=evidence,
                    description="The certificate is close to its notAfter date.",
                    remediation="Renew the certificate and automate renewal."))
            verify = cert.get("verification") or ""
            if verify and not re.match(r"(?i)(ok|0 \(ok\))", verify):
                out.append(finding(
                    "low", "Certificate not trusted: %s" % _trunc(verify, 120),
                    "cert-untrusted", cwe=["CWE-295"],
                    description="OpenSSL's default trust store did not accept the "
                                "certificate chain (hostname is not checked).",
                    evidence=evidence + ["Verification: %s" % verify],
                    remediation="Serve a certificate chain issued by a public CA, "
                                "including the intermediates."))

        # -- always: the observed facts, so a reader need not re-run the probe
        out.append(finding(
            "info", "TLS summary for %s" % service, "tls-summary",
            description="What the endpoint negotiated with an OpenSSL client: "
                        "versions, the cipher suite and the key-exchange group.",
            evidence=["Protocols: %s" % (", ".join(supported) or "none"),
                      "Default session: %s, %s, group %s" % (
                          default.get("protocol", "?"), default.get("cipher", "?"),
                          chosen or "n/a"),
                      "Hybrid ML-KEM groups: %s" % (", ".join(hybrid) or "none"),
                      "Pure ML-KEM groups: %s" % (", ".join(pure) or "none"),
                      "Probe: %s" % (doc.get("openssl") or "openssl")]))
        return out

    def parse_mailenum(self, path):
        doc = self._json(path)
        if not isinstance(doc, dict):
            return []
        host = doc.get("host", "")
        out = []
        for service in doc.get("results", []) or []:
            where = "%s:%s" % (host, service.get("port", ""))
            for probe in service.get("results", []) or []:
                verdict = probe.get("result")
                if verdict == "valid":
                    severity = "medium"
                    title = "Possible valid mail account: %s" % probe.get("user", "")
                elif verdict == "ambiguous":
                    severity = "low"
                    title = "Ambiguous mail account check: %s" % probe.get("user", "")
                else:
                    continue
                out.append(dyn_finding(
                    "mailenum", "email", severity, title, host, url=where,
                    rule_id=str(probe.get("method") or ""), cwe=["CWE-203"],
                    description="%s %s - compared against a control account that cannot "
                                "exist, so a differing answer is the whole signal."
                                % (service.get("service", ""), probe.get("method", "")),
                    evidence=[probe.get("evidence", "")],
                    remediation=remediation_for("enum-users")))
        for problem in doc.get("errors", []) or []:
            if problem.get("error"):
                out.append(dyn_finding(
                    "mailenum", "email", "info",
                    "%s:%s unreachable: %s" % (host, problem.get("port", ""),
                                               problem.get("error", "")),
                    host, url="%s:%s" % (host, problem.get("port", "")),
                    rule_id="unreachable"))
        return out

    def parse_swaks(self, path):
        text = self._text(path)
        if not text.strip():
            return []
        base = os.path.basename(path)
        match = re.match(r"swaks-(.*)-(\d+)\.txt$", base)
        host = match.group(1) if match else base
        port = match.group(2) if match else ""
        where = "%s:%s" % (host, port)
        tls_started = bool(re.search(r"TLS started|=== TLS", text))
        starttls_offered = "STARTTLS" in text
        auth_line = re.search(r"250[- ]AUTH\s+(.+)", text)
        auth_mechs = auth_line.group(1).strip() if auth_line else ""
        capabilities = "\n".join(line.strip() for line in text.splitlines()
                                 if re.search(r"250[- ]", line))
        out = []
        if port == "25" and not starttls_offered:
            out.append(dyn_finding(
                "swaks", "email", "low", "SMTP STARTTLS not offered", host, url=where,
                rule_id="starttls-absent", cwe=["CWE-319"], refs=[RFC_STARTTLS[1]],
                description="The SMTP service did not advertise STARTTLS, so mail is "
                            "exchanged with this host in cleartext.",
                evidence=[capabilities], request=text,
                remediation=remediation_for("starttls")))
        if auth_mechs and not tls_started and re.search(r"PLAIN|LOGIN", auth_mechs, re.I):
            out.append(dyn_finding(
                "swaks", "email", "medium", "SMTP AUTH offered without TLS", host,
                url=where, rule_id="auth-without-tls", cwe=["CWE-319"],
                refs=[RFC_STARTTLS[1]],
                description="Plaintext AUTH mechanisms (%s) are advertised on a session "
                            "where TLS was not established, so credentials would cross "
                            "the network in the clear." % auth_mechs,
                evidence=["AUTH %s" % auth_mechs], request=text,
                remediation="Advertise AUTH only after STARTTLS has succeeded, and "
                            "disable the plaintext mechanisms on unencrypted sessions."))
        out.append(dyn_finding(
            "swaks", "email", "info", "SMTP transaction transcript", host, url=where,
            rule_id="transcript",
            description="ESMTP capability probe. The connection quits after AUTH and no "
                        "message is ever sent. STARTTLS offered: %s; TLS established: %s."
                        % (starttls_offered, tls_started),
            evidence=[capabilities], request=text))
        return out

    def parse_checkdmarc(self, path):
        doc = self._json(path)
        if not isinstance(doc, dict):
            return []
        domain = doc.get("domain") or self.domain
        out = []

        def section(name):
            value = doc.get(name) or {}
            return value if isinstance(value, dict) else {}

        if doc.get("dnssec") is False:
            out.append(dyn_finding(
                "checkdmarc", "email", "low", "DNSSEC not enabled", domain, url=domain,
                rule_id="dnssec", cwe=["CWE-350"], refs=[RFC_DNSSEC[1]],
                description="The domain does not use DNSSEC, so DNS answers for it - "
                            "including the MX and mail-policy records the rest of these "
                            "checks read - are not cryptographically authenticated.",
                evidence=[domain],
                remediation="Enable DNSSEC at the DNS provider and confirm the DS record "
                            "is published at the registrar."))

        spf = section("spf")
        spf_record = spf.get("record")
        if not spf.get("valid", False) or not spf_record:
            out.append(dyn_finding(
                "checkdmarc", "email", "medium", "SPF record missing or invalid", domain,
                url=domain, rule_id="spf-missing", cwe=["CWE-290"], refs=[RFC_SPF[1]],
                description="No valid SPF record was found, so a receiver has no "
                            "published way to tell which hosts may send mail for this "
                            "domain.",
                evidence=[spf.get("error") or "no SPF record"],
                remediation="Publish an SPF TXT record listing the authorised senders, "
                            "ending in '-all' once that list is confirmed complete."))
        else:
            if re.search(r"[~?]all\s*$", str(spf_record)):
                out.append(dyn_finding(
                    "checkdmarc", "email", "low",
                    "SPF uses a soft or neutral fail (~all / ?all)", domain, url=domain,
                    rule_id="spf-softfail", refs=[RFC_SPF[1]],
                    description="SPF is published but does not hard-fail unauthorised "
                                "senders, so receivers are told to accept mail SPF "
                                "cannot vouch for.",
                    evidence=[spf_record],
                    remediation="Move to '-all' once the authorised-sender list is "
                                "confirmed complete."))
            for warning in spf.get("warnings", []) or []:
                out.append(dyn_finding(
                    "checkdmarc", "email", "info", "SPF warning", domain, url=domain,
                    rule_id="spf-warning", description=str(warning),
                    evidence=[spf_record], refs=[RFC_SPF[1]]))

        dmarc = section("dmarc")
        dmarc_record = dmarc.get("record")
        if not dmarc.get("valid", False) or not dmarc_record:
            out.append(dyn_finding(
                "checkdmarc", "email", "medium", "DMARC record missing or invalid",
                domain, url="_dmarc.%s" % domain, rule_id="dmarc-missing",
                cwe=["CWE-290"], refs=[RFC_DMARC[1]],
                description="No valid DMARC record was found. Without one a receiver has "
                            "no published policy for mail that fails SPF and DKIM, and "
                            "the domain owner gets no reports about it.",
                evidence=[dmarc.get("error") or "no DMARC record"],
                remediation="Publish a DMARC record at _dmarc.<domain>, starting at "
                            "p=none with rua reporting and tightening to quarantine and "
                            "then reject once the reports are clean."))
        else:
            tags = dmarc.get("tags") or {}
            policy = tags.get("p")
            if isinstance(policy, dict):
                policy = policy.get("value")
            if str(policy) == "none":
                out.append(dyn_finding(
                    "checkdmarc", "email", "low",
                    "DMARC policy is p=none (monitor only)", domain,
                    url="_dmarc.%s" % domain, rule_id="dmarc-none", refs=[RFC_DMARC[1]],
                    description="A DMARC record exists but its policy is 'none', so mail "
                                "that fails authentication is neither quarantined nor "
                                "rejected.",
                    evidence=[dmarc_record],
                    remediation="After reviewing the aggregate reports, tighten the "
                                "policy to quarantine and then to reject."))

        mta_sts = section("mta_sts")
        if not mta_sts.get("valid", False):
            out.append(dyn_finding(
                "checkdmarc", "email", "low", "MTA-STS not configured", domain,
                url="_mta-sts.%s" % domain, rule_id="mta-sts", cwe=["CWE-319"],
                refs=[RFC_MTASTS[1]],
                description="MTA-STS is not published, so a sending server cannot require "
                            "TLS for mail to this domain and can be downgraded to "
                            "cleartext by anyone on the path.",
                evidence=[mta_sts.get("error") or "no MTA-STS record"],
                remediation="Publish an MTA-STS policy - the DNS record and the HTTPS "
                            "policy file - in enforce mode."))

        tls_rpt = section("smtp_tls_reporting")
        if not tls_rpt.get("valid", False):
            out.append(dyn_finding(
                "checkdmarc", "email", "info",
                "SMTP TLS Reporting (TLS-RPT) not configured", domain,
                url="_smtp._tls.%s" % domain, rule_id="tls-rpt", refs=[RFC_TLSRPT[1]],
                description="No TLS-RPT record, so the domain receives no reports about "
                            "TLS negotiation failures for inbound mail.",
                evidence=[tls_rpt.get("error") or "no TLS-RPT record"],
                remediation="Publish a _smtp._tls TXT record (v=TLSRPTv1) with a rua "
                            "destination."))
        return out

    # -- nmap: the probe, the mail NSE scripts and the DNS NSE scripts ------
    # NSE reports in prose. These are the outputs that mean something is wrong
    # rather than something merely exists; everything else stays at info with
    # its raw output attached, which is where it belongs.
    @staticmethod
    def _nmap_script_sev(script_id, output):
        text = (output or "").lower()
        if script_id == "dns-zonetransfer" and "successfully" in text:
            return "high", "DNS zone transfer succeeded", ["CWE-200"], "zone-transfer"
        if script_id == "smtp-open-relay" and ("open relay" in text or "vulnerable" in text):
            return "high", "SMTP open relay", ["CWE-269"], "open-relay"
        if script_id == "smtp-enum-users" and "valid" in text:
            return "medium", "SMTP user enumeration possible", ["CWE-203"], "enum-users"
        if "brute" in script_id and ("vulnerable" in text or "successfully" in text):
            return "high", "Weak credentials accepted (%s)" % script_id, ["CWE-521"], script_id
        return "info", "nmap NSE: %s" % script_id, [], script_id

    def parse_nmap(self, path):
        base = os.path.basename(path)
        match = re.match(r"nmap-(probe|mail|dns)-(.*)\.xml$", base)
        category = {"probe": "probe", "mail": "email",
                    "dns": "dns"}.get(match.group(1), "dns") if match else "dns"
        host_hint = match.group(2) if match else ""
        try:
            root = ET.parse(path).getroot()
        except (ET.ParseError, OSError) as exc:
            warn("could not parse %s: %s" % (base, exc))
            return []
        out = []

        def script_finding(host, element):
            severity, title, cwe, key = self._nmap_script_sev(
                element.get("id", ""), element.get("output", ""))
            return dyn_finding(
                "nmap", category, severity, title, host, url=host,
                rule_id=element.get("id", ""), cwe=cwe,
                description="nmap NSE script output (%s)." % element.get("id", ""),
                evidence=[element.get("output", "")],
                remediation=remediation_for(key))

        for host_el in root.findall("host"):
            address_el = host_el.find("address")
            address = address_el.get("addr", "") if address_el is not None else ""
            host = address or host_hint
            ports_el = host_el.find("ports")
            for port_el in (ports_el.findall("port") if ports_el is not None else []):
                state = port_el.find("state")
                if state is not None and state.get("state") != "open":
                    continue
                port_id = port_el.get("portid", "")
                service_el = port_el.find("service")
                service = (service_el.get("name") if service_el is not None else "") or ""
                product = " ".join(x for x in [
                    service_el.get("product") if service_el is not None else "",
                    service_el.get("version") if service_el is not None else "",
                ] if x)
                out.append(dyn_finding(
                    "nmap", category, "info",
                    "Open port %s/%s" % (port_id, service or "?"), host,
                    url="%s:%s" % (host, port_id), rule_id="open-port",
                    description="%s/%s %s" % (port_id, service,
                                              port_el.get("protocol", "tcp")),
                    evidence=[product] if product else [],
                    remediation="Confirm the exposed service is meant to be reachable "
                                "from here, and restrict it with a firewall or ACL if "
                                "it is not."))
                for script_el in port_el.findall("script"):
                    out.append(script_finding(host, script_el))
            for script_el in host_el.findall("script"):
                out.append(script_finding(host, script_el))
        return out

    # -- dns ---------------------------------------------------------------
    def parse_subfinder(self, path):
        # `subfinder -json -o` writes one object per line, not a JSON array.
        # Both shapes are accepted because the flag has changed before and a
        # parser that returns nothing looks exactly like a tool that found
        # nothing.
        text = self._text(path)
        if not text.strip():
            return []
        entries = []
        try:
            doc = json.loads(text)
            entries = doc if isinstance(doc, list) else [doc]
        except ValueError:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    continue
        category = "recon" if "recon" in os.path.basename(path) else "dns"
        hosts = sorted({d.get("host", "") for d in entries
                        if isinstance(d, dict) and d.get("host")})
        if not hosts:
            return []
        return [dyn_finding(
            "subfinder", category, "info",
            "Passive subdomain enumeration: %d hosts" % len(hosts),
            self.domain or hosts[0], url=self.domain, rule_id="subdomains",
            description="Subdomains of the target found through passive sources, without "
                        "sending anything to the target itself.",
            evidence=hosts,
            remediation="Review the enumerated names for forgotten or unintended assets. "
                        "Anyone can run this query, so each one is already known.")]

    def parse_theharvester(self, path):
        text = self._text(path)
        if not text.strip():
            return []
        category = "recon" if "recon" in os.path.basename(path) else "dns"
        hosts = set()
        try:
            doc = json.loads(text)
            items = doc if isinstance(doc, list) else doc.get("hosts", [])
            for item in items or []:
                if isinstance(item, dict) and item.get("host"):
                    hosts.add(str(item["host"]).lower())
                elif isinstance(item, str) and _HOSTNAME_RE.match(item.strip().lower()):
                    hosts.add(item.strip().lower())
        except ValueError:
            for line in text.splitlines():
                candidate = line.strip().strip(",").strip('"').strip().lower()
                if _HOSTNAME_RE.match(candidate):
                    hosts.add(candidate)
        if not hosts:
            return []
        return [dyn_finding(
            "theHarvester", category, "info", "Passive OSINT: %d hosts" % len(hosts),
            self.domain, url=self.domain, rule_id="osint-hosts",
            description="Hosts and assets attributed to the domain by public datasets - "
                        "certificate transparency, passive DNS and search indexes.",
            evidence=sorted(hosts),
            remediation="Review the discovered assets for unintended public exposure.")]

    def parse_dnsrecon(self, path):
        text = self._text(path)
        # An empty file means the task produced nothing — a timeout, or a tool
        # that died on startup. Reporting "baseline records enumerated" with no
        # records behind it would claim coverage that does not exist.
        if not text.strip():
            return []
        base = os.path.basename(path)
        mode = base.replace("dnsrecon-", "").split("-")[0].split(".")[0]
        domain = self.domain
        if mode == "axfr":
            if re.search(r"AXFR: Success|successfully obtained the zone", text, re.I):
                return [dyn_finding(
                    "dnsrecon", "dns", "high", "DNS zone transfer (AXFR) succeeded",
                    domain, url=domain, rule_id="axfr", cwe=["CWE-200"],
                    description="An authoritative nameserver allowed a full zone "
                                "transfer, handing every record in the zone - a complete "
                                "map of the estate - to an anonymous client.",
                    evidence=[_trunc(text, 1500)],
                    remediation=remediation_for("zone-transfer"))]
            return [dyn_finding(
                "dnsrecon", "dns", "info", "Zone transfer refused", domain, url=domain,
                rule_id="axfr",
                description="AXFR was refused, which is the expected, secure answer.",
                evidence=[_trunc(text, 800)])]
        if mode in ("brt", "brute"):
            found = sorted({f for f in re.findall(
                r"(?:Possible subdomain found|possible subdomain)[:\s]+([a-z0-9.\-]+)",
                text, re.I) if f})
            if found:
                return [dyn_finding(
                    "dnsrecon", "dns", "low",
                    "Brute force: %d possible subdomains" % len(found), domain,
                    url=domain, rule_id="brute",
                    description="Subdomains found by dictionary brute force against the "
                                "zone. This also finds names that were never meant to be "
                                "published, which is the point.",
                    evidence=found,
                    remediation="Review the enumerated names for unintended exposure.")]
            return [dyn_finding(
                "dnsrecon", "dns", "info", "Brute force: no subdomains found", domain,
                url=domain, rule_id="brute", evidence=[_trunc(text, 800)])]
        return [dyn_finding(
            "dnsrecon", "dns", "info", "Standard DNS records (SOA/NS/MX and friends)",
            domain, url=domain, rule_id=mode or "std",
            description="Baseline record enumeration for the zone.",
            evidence=[_trunc(text, 3000)])]

    def parse_dnsx(self, path):
        out = []
        for line in self._text(path).splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                doc = json.loads(line)
            except ValueError:
                continue
            host = doc.get("host", "")
            records = []
            for kind in ("a", "aaaa", "cname", "ns", "mx", "txt", "caa", "srv", "ptr"):
                values = doc.get(kind)
                if values:
                    records.append("%s: %s" % (kind.upper(),
                                               ", ".join(str(v) for v in values)))
            soa = doc.get("soa")
            if isinstance(soa, list) and soa and isinstance(soa[0], dict):
                records.append("SOA: %s" % soa[0].get("ns", ""))
            axfr = doc.get("axfr") or {}
            if isinstance(axfr, dict) and (axfr.get("records") or axfr.get("data")):
                out.append(dyn_finding(
                    "dnsx", "dns", "high", "DNS zone transfer (AXFR) allowed", host,
                    url=host, rule_id="axfr", cwe=["CWE-200"],
                    description="dnsx obtained zone data by AXFR from an authoritative "
                                "nameserver.",
                    evidence=[_trunc(json.dumps(axfr), 1500)],
                    remediation=remediation_for("zone-transfer")))
            out.append(dyn_finding(
                "dnsx", "dns", "info",
                "DNS records (%s)" % doc.get("status_code", "NOERROR"), host, url=host,
                rule_id="records",
                description="The authoritative record set, read independently of "
                            "dnsrecon and nmap so the three can be compared.",
                evidence=records))
        return out

    def parse_dnstwist(self, path):
        text = self._text(path).strip()
        domain = self.domain
        # dnstwist writes a zero-byte file when -r finds no registered look-alikes.
        doc = []
        if text:
            try:
                doc = json.loads(text)
            except ValueError:
                return []
        registered = []
        for entry in (doc if isinstance(doc, list) else []):
            if not isinstance(entry, dict):
                continue
            if str(entry.get("fuzzer", "")).strip("*").lower() == "original":
                continue
            if entry.get("dns_a") or entry.get("dns_mx") or entry.get("dns_ns"):
                bits = [entry.get("domain", "")]
                if entry.get("dns_a"):
                    bits.append("A=%s" % ",".join(entry["dns_a"]))
                if entry.get("dns_mx"):
                    bits.append("MX=%s" % ",".join(entry["dns_mx"]))
                registered.append("  ".join(bits))
        if registered:
            return [dyn_finding(
                "dnstwist", "dns", "low",
                "Registered look-alike domains: %d" % len(registered), domain,
                url=domain, rule_id="typosquat", cwe=["CWE-1021"],
                description="Permutations of the target domain that are registered and "
                            "resolve. This is the infrastructure phishing and brand "
                            "impersonation are run from, and it belongs to someone else.",
                evidence=registered, refs=["https://github.com/elceef/dnstwist"],
                remediation="Check each look-alike for active malicious use; consider "
                            "defensively registering the high-risk permutations, and "
                            "pursue takedown of any confirmed abuse.")]
        return [dyn_finding(
            "dnstwist", "dns", "info", "No registered look-alike domains found", domain,
            url=domain, rule_id="typosquat",
            description="No registered typosquat permutation resolved at scan time.")]

    def parse_reverse(self, path):
        text = self._text(path).strip()
        if not text:
            return []
        return [dyn_finding(
            "reverse", "dns", "info", "Reverse DNS lookup",
            self.meta.get("TARGET", ""), url=self.meta.get("TARGET", ""),
            rule_id="ptr", description="PTR record for the target address.",
            evidence=[_trunc(text, 800)])]


# Read in this order purely so the progress line is readable; correlation does
# not care which tool was parsed first.
DYNAMIC_PARSERS = [
    ("nuclei-*.jsonl", "parse_nuclei"),
    ("zap-*.json", "parse_zap"),
    ("nikto-*.json", "parse_nikto"),
    ("whatweb-*.json", "parse_whatweb"),
    ("wafw00f-*.json", "parse_wafw00f"),
    ("testssl-*.json", "parse_testssl"),
    ("tlspqc-*.json", "parse_tlspqc"),
    ("mailenum-*.json", "parse_mailenum"),
    ("swaks-*.txt", "parse_swaks"),
    ("checkdmarc-*.json", "parse_checkdmarc"),
    ("nmap-*.xml", "parse_nmap"),
    ("subfinder*.json", "parse_subfinder"),
    ("theharvester*.json", "parse_theharvester"),
    # dnsrecon and the reverse lookup print to stdout, so their artefact is the
    # container log the runner captured. Both extensions are read because the
    # file was named .txt before the log path became the artefact.
    ("dnsrecon-*.txt", "parse_dnsrecon"),
    ("dnsrecon-*.log", "parse_dnsrecon"),
    ("dnsx-*.jsonl", "parse_dnsx"),
    ("dnstwist-*.json", "parse_dnstwist"),
    ("reverse-*.txt", "parse_reverse"),
    ("reverse-*.log", "parse_reverse"),
]


def load_all_dynamic(results_dir):
    """Every dastkit raw file parsed into findings, plus the scan's own state."""
    scan = DynamicScan(results_dir)
    scan.load_meta()
    scan.load_tasks()
    findings, seen = [], set()
    for pattern, method in DYNAMIC_PARSERS:
        for path in scan.raw(pattern):
            got = getattr(scan, method)(path) or []
            for f in got:
                f["extra"]["source_file"] = os.path.basename(path)
                seen.add(f["tool"])
            findings.extend(got)
    return scan, findings, sorted(seen)


# ---------------------------------------------------------------------------
# correlation
# ---------------------------------------------------------------------------

class Union:
    """Minimal union-find — clusters findings that describe the same defect."""

    def __init__(self, n):
        self.parent = list(range(n))

    def find(self, a):
        while self.parent[a] != a:
            self.parent[a] = self.parent[self.parent[a]]
            a = self.parent[a]
        return a

    def union(self, a, b):
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


# Tools label the same defect with neighbouring CWEs — Semgrep calls
# `system("grep " + input)` CWE-94 where gosec calls it CWE-78, and both are
# defensible. Comparing raw CWE ids would leave those as two findings and lose
# the corroboration signal, so equivalence is evaluated per family. Used only for
# correlation; the report still shows each tool's own CWE.
CWE_FAMILIES = [
    {77, 78, 88, 94, 95, 96, 1336},   # injection reaching an interpreter or shell
    {79, 80, 116},                    # output encoding / XSS
    {22, 23, 35, 36, 73},             # path traversal
    {89, 564},                        # SQL injection
    {326, 327, 328, 330, 916},        # weak crypto and weak randomness
    {295, 297, 298, 299, 599},        # certificate and TLS validation
    {502, 915},                       # deserialisation
    {798, 259, 321, 522, 532},        # credential exposure
    {601, 918},                       # redirect and SSRF
    {200, 209, 215, 489},             # information and debug exposure
    {306, 862, 863, 285},             # missing or broken authorisation
]


def cwe_family_keys(cwes):
    """Map CWE ids to comparison keys, collapsing each family to one key."""
    keys = set()
    for c in cwes:
        try:
            num = int(str(c).split("-")[1])
        except (IndexError, ValueError):
            keys.add(str(c))
            continue
        for idx, family in enumerate(CWE_FAMILIES):
            if num in family:
                keys.add(f"fam{idx}")
                break
        else:
            keys.add(f"cwe{num}")
    return keys


def _title_key(text):
    text = re.sub(r"[^a-z0-9 ]+", " ", (text or "").lower())
    return " ".join(sorted(set(text.split())))


def _same_defect(a, b):
    """Should two findings at the same location be treated as one?

    Deliberately conservative. Merging distinct defects hides work; leaving two
    reports of one defect separate only costs a duplicate row.
    """
    ca, cb = set(a["cwe"]), set(b["cwe"])
    if ca and cb:
        return bool(cwe_family_keys(ca) & cwe_family_keys(cb))
    if not ca and not cb:
        return difflib.SequenceMatcher(
            None, _title_key(a["title"]), _title_key(b["title"])).ratio() > 0.62
    # One side has no CWE at all: fall back to a stricter title comparison.
    return difflib.SequenceMatcher(
        None, _title_key(a["title"]), _title_key(b["title"])).ratio() > 0.78


def dyn_location_key(finding):
    """The place a dynamic finding is about, in a form two tools can agree on.

    Tools spell the same endpoint several ways — `https://h/a?x=1`, `http://h/a`,
    `h:443/a`. They have to reduce to one string or correlation silently fails,
    exactly as it does for a file path reported three ways. Query strings go: two
    tools finding the same defect on the same path rarely arrive with the same
    parameters, and the parameter is in the evidence either way.
    """
    text = str(finding.get("url") or finding.get("host") or "").strip().lower()
    if "//" in text:
        text = text.split("//", 1)[1]
    text = text.split("?", 1)[0].split("#", 1)[0]
    host, _, path = text.partition("/")
    # A default port is the same place as no port at all.
    for suffix in (":80", ":443"):
        if host.endswith(suffix):
            host = host[: -len(suffix)]
    path = "/" + path.strip("/") if path.strip("/") else "/"
    return host + path


def dedupe_ids(results):
    """Make every finding id unique, in place.

    The id hashes category, place, weakness and package — not the CVE — so several
    advisories against one package in one lockfile collide. Ids key the triage
    verdicts and the code quotes, so they must be unique.
    """
    seen = {}
    for r in results:
        n = seen.get(r["id"], 0) + 1
        seen[r["id"]] = n
        if n > 1:
            r["id"] = f"{r['id']}-{n}"
    return results


def correlate(findings):
    n = len(findings)
    uf = Union(n)

    # --- dependency findings: identity is (package, version, advisory) -------
    # Advisory aliases are unioned first so GHSA-xxxx and its CVE collapse.
    alias_groups = []
    for f in findings:
        ids = set(f["cve"]) | set(f["ghsa"])
        if f["rule_id"]:
            ids.add(f["rule_id"].upper() if f["rule_id"].upper().startswith("CVE") else f["rule_id"])
        if ids:
            alias_groups.append(ids)

    canon = {}
    for group in alias_groups:
        # Prefer a CVE as the canonical id; it is the identifier people search.
        cves = sorted(i for i in group if i.upper().startswith("CVE-"))
        head = cves[0] if cves else sorted(group)[0]
        root = canon.get(head, head)
        for i in group:
            canon[i] = root
        for i in group:
            if i in canon and canon[i] != root:
                canon[i] = root

    def advisory_key(f):
        ids = sorted(set(f["cve"]) | set(f["ghsa"]) | ({f["rule_id"]} if f["rule_id"] else set()))
        for i in ids:
            if i in canon:
                return canon[i]
        return ids[0] if ids else ""

    sca_index = defaultdict(list)
    for i, f in enumerate(findings):
        if f["category"] != "sca":
            continue
        pkg = f.get("package") or {}
        key = ((pkg.get("name") or "").lower(),
               (pkg.get("version") or ""),
               advisory_key(f))
        sca_index[key].append(i)
    for idxs in sca_index.values():
        for j in idxs[1:]:
            uf.union(idxs[0], j)

    # --- secrets: identity is the location, or the secret digest -------------
    secret_index = defaultdict(list)
    for i, f in enumerate(findings):
        if f["category"] != "secrets":
            continue
        digest = (f.get("extra") or {}).get("secret_digest")
        key = ("d", digest) if digest else ("l", f["file"], f["start_line"])
        secret_index[key].append(i)
        # A location key as well, so digest-bearing and location-only tools meet.
        if digest and f["file"]:
            secret_index[("l", f["file"], f["start_line"])].append(i)
    for idxs in secret_index.values():
        for j in idxs[1:]:
            uf.union(idxs[0], j)

    # --- code and IaC findings: same file, near-same line, same defect -------
    line_index = defaultdict(list)
    for i, f in enumerate(findings):
        if f["category"] not in ("sast", "iac"):
            continue
        if not f["file"]:
            continue
        line_index[f["file"]].append(i)

    for _path, idxs in line_index.items():
        idxs.sort(key=lambda i: findings[i]["start_line"])
        for pos, i in enumerate(idxs):
            for j in idxs[pos + 1:]:
                if abs(findings[j]["start_line"] - findings[i]["start_line"]) > 2:
                    break
                if findings[i]["category"] != findings[j]["category"]:
                    continue
                if _same_defect(findings[i], findings[j]):
                    uf.union(i, j)

    # --- dynamic findings: same place, same defect --------------------------
    # The static branch above compares a file and a line; here it is a host and
    # a URL path, and the reason for requiring both is the same. Two tools
    # reporting "open port" on one host are not describing one finding unless
    # they mean the same port, and the location key is what carries that.
    dyn_index = defaultdict(list)
    for i, f in enumerate(findings):
        if f["category"] not in DYNAMIC_CATEGORIES:
            continue
        dyn_index[(f["category"], dyn_location_key(f))].append(i)

    for idxs in dyn_index.values():
        for pos, i in enumerate(idxs):
            for j in idxs[pos + 1:]:
                if findings[i]["tool"] == findings[j]["tool"]:
                    continue
                if _same_defect(findings[i], findings[j]):
                    uf.union(i, j)

    # A shared CVE on one host is the same vulnerability however the two tools
    # worded it — this is the one dynamic case that does not need the paths to
    # agree, because a host-level CVE is not about a path.
    cve_index = defaultdict(list)
    for i, f in enumerate(findings):
        if f["category"] not in DYNAMIC_CATEGORIES:
            continue
        for cve in f["cve"]:
            cve_index[(f["host"], cve)].append(i)
    for idxs in cve_index.values():
        for j in idxs[1:]:
            uf.union(idxs[0], j)

    clusters = defaultdict(list)
    for i in range(n):
        clusters[uf.find(i)].append(findings[i])
    return list(clusters.values())


def score(cluster):
    tools = sorted({f["tool"] for f in cluster})
    severity = worst([f["severity"] for f in cluster])

    base = SEV_BASE[severity]
    corroboration = min(30, (len(tools) - 1) * 15)
    precision = sum(TOOL_PRECISION.get(t, 60) for t in tools) / len(tools) / 100.0 * 15

    bonus = 0
    if any(f.get("fix") for f in cluster):
        bonus += 8
    if any((f.get("extra") or {}).get("verified") for f in cluster):
        bonus += 10
    # A dynamic finding whose tool kept the response is not an inference about
    # what the target might do — it is a record of what the target did do. That
    # is the strongest single piece of evidence either kit produces, and it is
    # the dynamic counterpart of a known fix version.
    if any(f.get("response") for f in cluster):
        bonus += 6
    if any(f["cve"] for f in cluster):
        bonus += 5
    # A lone low-precision tool on a low-severity finding is the classic false
    # positive; push it down the queue rather than dropping it.
    if len(tools) == 1 and TOOL_PRECISION.get(tools[0], 60) < 65 \
            and severity in ("low", "info"):
        bonus -= 12

    return max(0, min(100, int(round(base + corroboration + precision + bonus))))


def merge_cluster(cluster):
    tools = sorted({f["tool"] for f in cluster})
    severity = worst([f["severity"] for f in cluster])

    # Prefer a finding that points at a real source file. A tool that located a
    # dependency inside a generated SBOM is technically correct and completely
    # unhelpful to someone trying to find the manifest to edit.
    def _location_rank(f):
        path = f.get("file") or ""
        if not path:
            return 2
        if "/raw/" in path or path.endswith((".cdx.json", ".spdx.json")):
            return 1
        return 0

    primary = sorted(cluster, key=lambda f: (
        _location_rank(f), SEV_RANK[f["severity"]],
        -TOOL_PRECISION.get(f["tool"], 60)))[0]

    cwes, cves, ghsas = set(), set(), set()
    for f in cluster:
        cwes.update(f["cwe"]); cves.update(f["cve"]); ghsas.update(f["ghsa"])

    fix = next((f["fix"] for f in cluster if f.get("fix")), "")
    pkg = next((f["package"] for f in cluster if f.get("package")), None)
    sev_disagreement = sorted({f["severity"] for f in cluster})

    def first(field):
        return next((f[field] for f in cluster if f.get(field)), "")

    # Evidence is unioned rather than taken from the primary: when two tools
    # both saw something, both observations are worth keeping, and a reader
    # comparing them is exactly how a corroborated finding gets confirmed.
    evidence, seen_evidence = [], set()
    for f in cluster:
        for item in f.get("evidence") or []:
            if item not in seen_evidence:
                seen_evidence.add(item)
                evidence.append(item)

    refs, seen_refs = [], set()
    for f in cluster:
        for url in f.get("refs") or []:
            if url not in seen_refs:
                seen_refs.add(url)
                refs.append(url)

    scores = [f["cvss_score"] for f in cluster if f.get("cvss_score") is not None]
    cvss_score = max(scores) if scores else None
    cvss_vector = next((f["cvss_vector"] for f in cluster
                        if f.get("cvss_score") == cvss_score and f.get("cvss_vector")), "")

    ident = "|".join([
        primary["category"], primary["file"], str(primary["start_line"]),
        ",".join(sorted(cwes)) or primary["rule_id"],
        (pkg or {}).get("name") or "",
    ])

    merged = {
        "id": hashlib.sha256(ident.encode()).hexdigest()[:16],
        "category": primary["category"],
        "title": primary["title"],
        "description": primary["description"],
        "severity": severity,
        "confidence": score(cluster),
        "corroboration": len(tools),
        "tools": tools,
        "file": primary["file"],
        "start_line": primary["start_line"],
        "end_line": primary["end_line"],
        "cwe": sorted(cwes, key=lambda c: int(c.split("-")[1])),
        "cve": sorted(cves),
        "ghsa": sorted(ghsas),
        "package": pkg,
        "fix": fix,
        "help_uri": next((f["help_uri"] for f in cluster if f.get("help_uri")), ""),
        "snippet": primary.get("snippet", ""),
        "severity_disagreement": sev_disagreement if len(sev_disagreement) > 1 else [],
        "rules": sorted({f"{f['tool']}:{f['rule_id']}" for f in cluster if f["rule_id"]}),
        # dynamic location and evidence — empty on a static finding, and every
        # renderer treats them the same way: shown when present, skipped when not
        "host": primary.get("host", ""),
        "url": primary.get("url", ""),
        "evidence": evidence[:500],
        "request": first("request"),
        "response": first("response"),
        "repro": first("repro"),
        "remediation": first("remediation"),
        "cvss_vector": cvss_vector,
        "cvss_score": cvss_score,
        "refs": refs,
    }
    merged["references"] = build_references(merged)
    return merged


# ---------------------------------------------------------------------------
# loading
# ---------------------------------------------------------------------------

SARIF_TOOLS = {
    "semgrep": "semgrep", "bearer": "bearer", "bandit": "bandit",
    "njsscan": "njsscan", "gosec": "gosec", "brakeman": "brakeman",
    "checkov": "checkov", "hadolint": "hadolint", "pmd": "pmd", "psalm": "psalm", "gitleaks": "gitleaks",
    "gitleaks-history": "gitleaks",
}


# Semgrep's own severities, as the AppSec Platform shows them. The SARIF cannot
# carry them: it folds critical and error into "error" and info into "note".
SEMGREP_PLATFORM_SEV = {"critical": "critical", "error": "high", "high": "high",
                        "warning": "medium", "medium": "medium", "info": "low",
                        "low": "low"}


def apply_semgrep_platform_severity(findings, raw_dir):
    """Replace the severity of Semgrep findings with the rule's own severity,
    read from raw/semgrep.json (the same run's JSON output), matched on rule id,
    file and line. Returns how many findings changed. A run with no semgrep.json,
    or a finding it does not list, keeps the SARIF-derived severity."""
    doc = read_json(os.path.join(raw_dir, "semgrep.json"))
    if not isinstance(doc, dict):
        return 0
    sev = {}
    for r in doc.get("results") or []:
        s = SEMGREP_PLATFORM_SEV.get(str((r.get("extra") or {}).get("severity") or "").lower())
        if s:
            sev[(r.get("check_id"), relpath(r.get("path")), (r.get("start") or {}).get("line"))] = s
    changed = 0
    for f in findings:
        if f.get("tool") != "semgrep":
            continue
        s = sev.get((f.get("rule_id"), f.get("file"), f.get("start_line")))
        if s and s != f["severity"]:
            f["severity"] = s
            changed += 1
    return changed


def load_all(raw_dir):
    findings, sarif_runs, seen_tools = [], [], set()

    for name in sorted(os.listdir(raw_dir)):
        path = os.path.join(raw_dir, name)
        if not os.path.isfile(path) or name.startswith("."):
            continue
        stem, ext = os.path.splitext(name)

        if ext == ".sarif":
            doc = read_json(path)
            if not doc:
                continue
            tool = SARIF_TOOLS.get(stem, stem)
            got = parse_sarif(doc, tool)
            if stem == "gitleaks-history":
                for f in got:
                    f["extra"]["history"] = True
                    f["title"] = f["title"] + " (in git history)"
            findings.extend(got)
            sarif_runs.extend(doc.get("runs", []) or [])
            seen_tools.add(tool)

        elif name == "trivy.json":
            doc = read_json(path)
            if doc:
                findings.extend(parse_trivy(doc)); seen_tools.add("trivy")

        elif name == "grype.json":
            doc = read_json(path)
            if doc:
                findings.extend(parse_grype(doc)); seen_tools.add("grype")

        elif name == "osv.json":
            doc = read_json(path)
            if doc:
                findings.extend(parse_osv(doc)); seen_tools.add("osv")

        elif name == "shellcheck.json":
            doc = read_json(path)
            if doc:
                findings.extend(parse_shellcheck(doc)); seen_tools.add("shellcheck")

        elif name == "trufflehog.jsonl":
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                findings.extend(parse_trufflehog(fh)); seen_tools.add("trufflehog")

    n = apply_semgrep_platform_severity(findings, raw_dir)
    if n:
        print(f"  semgrep: {n} severities taken from the rules' own (Platform) severity",
              file=sys.stderr)
    return findings, sarif_runs, sorted(seen_tools)


def load_sbom(raw_dir):
    path = os.path.join(raw_dir, "sbom.cdx.json")
    # Absent whenever Syft was not among the selected tools — not a problem.
    if not os.path.isfile(path):
        return {"components": 0, "by_ecosystem": {}}
    doc = read_json(path)
    if not doc:
        return {"components": 0, "by_ecosystem": {}}
    comps = doc.get("components", []) or []
    by_eco = defaultdict(int)
    for c in comps:
        purl = c.get("purl") or ""
        eco = purl.split("/")[0].replace("pkg:", "") if purl.startswith("pkg:") else (c.get("type") or "unknown")
        by_eco[eco] += 1
    return {"components": len(comps), "by_ecosystem": dict(sorted(by_eco.items(), key=lambda kv: -kv[1]))}


# ---------------------------------------------------------------------------
# outputs
# ---------------------------------------------------------------------------

def build_sarif(results, meta):
    kit = meta.get("kit", "sastkit")
    rules, rule_index, sarif_results = [], {}, []
    for r in results:
        rid = (r["rules"][0].split(":", 1)[1] if r["rules"] else r["id"]) or r["id"]
        rid = f"{kit}/{r['category']}/{rid}"
        if rid not in rule_index:
            rule_index[rid] = len(rules)
            rules.append({
                "id": rid,
                "name": r["title"][:120],
                "shortDescription": {"text": r["title"][:220]},
                "fullDescription": {"text": (r["description"] or r["title"])[:1000]},
                "helpUri": r["help_uri"] or "https://cwe.mitre.org/",
                "properties": {
                    "tags": r["cwe"] + [r["category"]],
                    "security-severity": {
                        "critical": "9.5", "high": "8.0", "medium": "5.5",
                        "low": "3.0", "info": "1.0"}[r["severity"]],
                },
            })
        sarif_results.append({
            "ruleId": rid,
            "ruleIndex": rule_index[rid],
            "level": {"critical": "error", "high": "error", "medium": "warning",
                      "low": "note", "info": "note"}[r["severity"]],
            "message": {"text": f"{r['title']} [confidence {r['confidence']}/100, "
                                f"{r['corroboration']} tool(s): {', '.join(r['tools'])}]"},
            "partialFingerprints": {f"{kit}Id": r["id"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": r["file"] or "unknown"},
                    "region": {"startLine": max(1, r["start_line"] or 1),
                               "endLine": max(1, r["end_line"] or r["start_line"] or 1)},
                }
            }],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": kit,
                "informationUri": "https://github.com/",
                "version": meta.get("version", "1.0.0"),
                "rules": rules,
            }},
            "results": sarif_results,
            "invocations": [{
                "executionSuccessful": True,
                **({"startTimeUtc": meta["scan_started_at"]} if meta.get("scan_started_at") else {}),
                "endTimeUtc": meta.get("generated_at"),
            }],
        }],
    }


def summarise(results, meta, sbom, tool_status):
    counts = {s: 0 for s in SEVERITIES}
    by_cat = defaultdict(lambda: {s: 0 for s in SEVERITIES})
    by_tool = defaultdict(int)
    for r in results:
        counts[r["severity"]] += 1
        by_cat[r["category"]][r["severity"]] += 1
        for t in r["tools"]:
            by_tool[t] += 1

    corroborated = sum(1 for r in results if r["corroboration"] >= 2)
    files = defaultdict(int)
    for r in results:
        if r["file"]:
            files[r["file"]] += 1

    # Agreement, by the place a finding is about — a host for a dynamic scan, a
    # file for a static one. It answers a question the per-finding corroboration
    # count cannot: not "did two tools agree on this defect" but "did anything
    # corroborate anything here at all". A location where every non-trivial
    # finding rests on one tool is where triage should start, and a location
    # where nothing looked is not the same as one where everything passed.
    agreement_tools = defaultdict(set)
    agreement_count = defaultdict(lambda: [0, 0])
    for r in results:
        if r["severity"] == "info":
            continue
        where = r["host"] or r["file"]
        if where:
            agreement_tools[where].update(r["tools"])
            agreement_count[where][0] += 1
            agreement_count[where][1] += r["corroboration"] >= 2
    agreement = [
        {"where": where, "tools": sorted(tools), "corroborated": len(tools) >= 2,
         "findings": agreement_count[where][0],
         "multi_tool_findings": agreement_count[where][1]}
        for where, tools in sorted(agreement_tools.items())
    ]

    scored = [r["cvss_score"] for r in results if r.get("cvss_score") is not None]

    # A single blocking number for dashboards. Weighted by severity, then capped.
    risk = min(100, counts["critical"] * 20 + counts["high"] * 8
               + counts["medium"] * 2 + counts["low"])
    grade = "A" if risk < 5 else "B" if risk < 20 else "C" if risk < 45 else "D" if risk < 75 else "F"

    return {
        "total": len(results),
        "by_severity": counts,
        "by_category": {k: dict(v) for k, v in by_cat.items()},
        "by_tool": dict(sorted(by_tool.items(), key=lambda kv: -kv[1])),
        "corroborated": corroborated,
        "single_source": len(results) - corroborated,
        "disagreements": sum(1 for r in results if r["severity_disagreement"]),
        "top_files": sorted(files.items(), key=lambda kv: -kv[1])[:15],
        "agreement": agreement,
        "cvss_max": max(scored) if scored else None,
        "cvss_scored": len(scored),
        "sbom": sbom,
        "risk_score": risk,
        "grade": grade,
        "tool_status": tool_status,
        "generated_at": meta.get("generated_at"),
        # `repository` is the historical name of this field and stays for
        # compatibility; `subject` is what the renderers read, because in a
        # dynamic scan the thing under test is a target, not a repository.
        "repository": meta.get("repository"),
        "subject": meta.get("repository"),
        "subject_label": KITS.get(meta.get("kit", "sastkit"), KITS["sastkit"])["subject"],
        "kit": meta.get("kit", "sastkit"),
        "scope": meta.get("languages"),
        "languages": meta.get("languages"),
        "duration_seconds": meta.get("duration_seconds"),
    }


def tool_status_from_tasks(tasks):
    """Roll a dastkit task list up into one row per tool.

    A tool runs once per host, so it has several outcomes rather than one. The
    rollup is deliberately pessimistic: any failure makes the tool's coverage
    incomplete, and saying so is the entire purpose of this table. A tool whose
    every task was skipped did not fail — it had nothing to look at.
    """
    order, seen = [], {}
    for task in tasks:
        tool = task.get("reports_as") or task.get("tool") or "?"
        if tool not in seen:
            seen[tool] = {"tool": tool, "statuses": [], "ids": []}
            order.append(tool)
        seen[tool]["statuses"].append(task.get("status") or "pending")
        seen[tool]["ids"].append(task.get("tool") or tool)

    rows = []
    for tool in order:
        statuses = seen[tool]["statuses"]
        if "failed" in statuses:
            status = "failed"
        elif all(st == "skipped" for st in statuses):
            status = "skipped"
        elif any(st in ("pending", "running") for st in statuses):
            status = "incomplete"
        else:
            status = "ok"
        ids = sorted(set(seen[tool]["ids"]))
        detail = ", ".join(sorted(set(statuses)))
        # Name the planned tasks when they are not simply the tool itself, so a
        # failed "nmap" row says which of the three nmap tasks failed.
        if ids != [tool]:
            detail += " (" + ", ".join(ids) + ")"
        rows.append({"tool": tool, "status": status, "tasks": len(statuses),
                     "detail": detail})
    return rows


def is_dynamic(summary):
    return summary.get("kit") == "dastkit"


def review_read(summary):
    """What the Claude review tool read, in words."""
    return ("the captured tool output (read-only; no network, no probes)"
            if is_dynamic(summary) else "the repository")


def claude_cell(r):
    """One short phrase for the Claude column: its verdict, or that it found this itself."""
    t = r.get("triage")
    if CLAUDE in r["tools"]:
        return "found by Claude" + ("" if r.get("overlaps") else " (new)")
    if not t:
        return "—"
    out = f"{VERDICT_LABEL.get(t['verdict'], t['verdict'])} {t['confidence']}"
    adj = t.get("adjusted_severity")
    if adj and adj != r["severity"]:
        out += f" (severity: {adj})"
    return out


def write_markdown(path, summary, results):
    L = []
    a = L.append
    a(f"# Security scan — {summary['subject']}\n")
    a(f"_{summary['kit']} · {summary['subject_label'].lower()} tested "
      f"{when_text(summary)}_\n")
    notice = filter_notice(summary)
    if notice:
        a(f"> {notice}\n")
    a(f"**Grade {summary['grade']}** · risk {summary['risk_score']}/100 · "
      f"{summary['total']} findings · generated {summary['generated_at']}\n")

    a("## Severity\n")
    a("| Critical | High | Medium | Low | Info |")
    a("|---:|---:|---:|---:|---:|")
    c = summary["by_severity"]
    a(f"| {c['critical']} | {c['high']} | {c['medium']} | {c['low']} | {c['info']} |\n")

    a("## Confidence\n")
    a(f"- Corroborated by 2+ independent tools: **{summary['corroborated']}**")
    a(f"- Reported by a single tool: {summary['single_source']}")
    a(f"- Findings where tools disagreed on severity: {summary['disagreements']}")
    if summary["cvss_max"] is not None:
        a(f"- Highest CVSS base score: **{summary['cvss_max']:.1f}** "
          f"({summary['cvss_scored']} findings carried a vector)")
    a("")

    tri = summary.get("triage")
    if tri:
        c = tri["counts"]
        a("## Claude\n")
        if tri["has_triage"]:
            a(f"- **Triage** — read report-full.html and annotated {tri['judged']} scanner "
              f"findings: **{c['confirmed']} confirmed**, {c['needs_review']} need review, "
              f"{c['false_positive']} false positives, {c['not_security']} not security issues. "
              "Nothing was removed or hidden: every finding is still counted."
              + (f" It would rate {tri['severity_disagreements']} at a different severity."
                 if tri["severity_disagreements"] else ""))
            if tri["not_judged_over_cap"]:
                a(f"- {tri['not_judged_over_cap']} findings were over the cap and were not triaged.")
        if tri["has_review"]:
            a(f"- **Review tool** — read {review_read(summary)} and raised {tri['extra_findings']} "
              f"findings, **{tri['found_only_by_claude']} that no scanner reported** and "
              f"{tri['found_with_scanners']} at places a scanner also flagged.")
        for e in tri["errors"]:
            a(f"- error: {e}")
        a("")

    a("## Tool health\n")
    # A static scan times each tool; a dynamic one runs each tool once per host
    # and records how each of those tasks ended. A column of blank durations
    # would be worse than either.
    if summary["kit"] == "dastkit":
        a("| Tool | Status | Findings | Tasks | Outcomes |")
        a("|---|---|---:|---:|---|")
        for t in summary["tool_status"]:
            a(f"| {t['tool']} | {t['status']} | {summary['by_tool'].get(t['tool'], 0)} "
              f"| {t.get('tasks', '')} | {t.get('detail', '')} |")
    else:
        a("| Tool | Status | Findings | Seconds |")
        a("|---|---|---:|---:|")
        for t in summary["tool_status"]:
            a(f"| {t['tool']} | {t['status']} | {summary['by_tool'].get(t['tool'], 0)} "
              f"| {t.get('duration', '')} |")
    a("")

    if summary["kit"] != "dastkit":
        a("## Software bill of materials\n")
        a(f"- Components inventoried: **{summary['sbom']['components']}**")
        for eco, n in list(summary["sbom"]["by_ecosystem"].items())[:10]:
            a(f"  - {eco}: {n}")
        a("")

    top = [r for r in results if r["severity"] in ("critical", "high")][:60]
    if top:
        a("## Critical and high findings\n")
        a("| Sev | Conf | Scanners | Claude | Location | Finding | Fix | Reference |")
        a("|---|---:|---|---|---|---|---|---|")
        for r in top:
            loc = f"`{r['file']}:{r['start_line']}`" if r["file"] else "—"
            title = r["title"].replace("|", "\\|")[:110]
            fix = (r["fix"] or "—").replace("|", "\\|")[:40]
            a(f"| {r['severity']} | {r['confidence']} | "
              f"{len([t for t in r['tools'] if t != CLAUDE])} | {claude_cell(r)} | {loc} | "
              f"{title} | {fix} | {primary_reference(r)} |")
        a("")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(L))


HTML_TEMPLATE = """<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__KIT__ — __REPO__</title>
<style>
:root{--bg:#fbfbfa;--panel:#fff;--ink:#1a1a19;--mute:#6b6b66;--line:#e5e4e0;
--crit:#b3261e;--high:#c4551d;--med:#9a6b00;--low:#4a6fa5;--info:#6b6b66;--ok:#2d6a4f;}
@media(prefers-color-scheme:dark){:root{--bg:#151513;--panel:#1e1e1c;--ink:#ecebe6;
--mute:#9b9a93;--line:#33322e;--crit:#f2554a;--high:#f08a3c;--med:#e0b341;--low:#7aa5d8;--info:#9b9a93;--ok:#5fbf8f;}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif}
.wrap{max-width:1240px;margin:0 auto;padding:32px 24px 80px}
h1{font-size:26px;margin:0 0 4px;letter-spacing:-.02em}
.sub{color:var(--mute);font-size:13px;margin-bottom:28px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .n{font-size:28px;font-weight:600;letter-spacing:-.03em;line-height:1.1}
.card .l{font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--mute);margin-top:3px}
.grade{font-size:44px!important}
.bar{display:flex;height:8px;border-radius:99px;overflow:hidden;margin:18px 0 26px;background:var(--line)}
.bar i{display:block}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;align-items:center}
input[type=search]{flex:1;min-width:220px;padding:9px 12px;border:1px solid var(--line);
border-radius:8px;background:var(--panel);color:var(--ink);font-size:14px}
.chip{border:1px solid var(--line);background:var(--panel);color:var(--mute);border-radius:99px;
padding:6px 13px;font-size:12.5px;cursor:pointer;user-select:none}
.chip.on{background:var(--ink);color:var(--bg);border-color:var(--ink)}
table{width:100%;border-collapse:collapse;background:var(--panel);
border:1px solid var(--line);border-radius:10px;overflow:hidden}
th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute);
padding:11px 12px;border-bottom:1px solid var(--line);cursor:pointer;white-space:nowrap}
td{padding:11px 12px;border-bottom:1px solid var(--line);vertical-align:top;font-size:13.5px}
tr:last-child td{border-bottom:none}
tr.row,tr.agree{cursor:pointer}
tr.row:hover td{background:rgba(127,127,127,.06)}
.sev{font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.04em}
.sev.critical{color:var(--crit)}.sev.high{color:var(--high)}.sev.medium{color:var(--med)}
.sev.low{color:var(--low)}.sev.info{color:var(--info)}
.loc{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;color:var(--mute);
overflow-wrap:break-word;max-width:270px;display:inline-block}
.tools{display:flex;gap:4px;flex-wrap:wrap}
.tool{font-size:10.5px;background:var(--bg);border:1px solid var(--line);
border-radius:4px;padding:1px 6px;color:var(--mute)}
.corr{font-weight:600;color:var(--ok)}
.conf{font-variant-numeric:tabular-nums}
.detail td{background:rgba(127,127,127,.045);font-size:13px}
.detail .desc{white-space:pre-wrap;color:var(--mute);margin-bottom:8px;max-width:900px}
.ev{margin-top:10px}
.ev .h{font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--mute);
margin-bottom:4px}
.ev pre{margin:0;padding:9px 11px;background:var(--bg);border:1px solid var(--line);
border-radius:6px;font-family:ui-monospace,Menlo,monospace;font-size:11.5px;
line-height:1.5;white-space:pre-wrap;word-break:break-word;max-height:340px;
overflow:auto}
.ev p{margin:0;font-size:12.5px;max-width:900px}
.cvss{font-variant-numeric:tabular-nums;color:var(--mute)}
.detail code{font-family:ui-monospace,Menlo,monospace;font-size:12px;background:var(--bg);
border:1px solid var(--line);border-radius:4px;padding:1px 5px}
.kv{display:grid;grid-template-columns:120px 1fr;gap:4px 14px;font-size:12.5px}
.kv b{color:var(--mute);font-weight:500}
.refs{margin-top:10px;padding-top:9px;border-top:1px solid var(--line)}
.refs .h{font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--mute);
margin-bottom:5px}
.refs a{display:inline-block;margin:0 7px 5px 0;padding:2px 9px;border:1px solid var(--line);
border-radius:99px;font-size:12px;color:var(--ink);text-decoration:none;background:var(--bg)}
.refs a:hover{border-color:var(--ink)}
.refs a .k{color:var(--mute);font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;
margin-right:5px}
th[data-k]{position:relative}
th .dir{color:var(--mute);font-weight:400}
.editions{font-size:12.5px;color:var(--mute);margin-bottom:18px}
.editions a{color:var(--ink)}
.warnbox{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--med);
border-radius:8px;padding:12px 15px;margin-bottom:20px;font-size:13px}
.empty{padding:40px;text-align:center;color:var(--mute)}
h2{font-size:15px;margin:34px 0 12px;letter-spacing:-.01em}
.overflow{overflow-x:auto}
/* Someone will press Cmd-P here rather than opening the other file. This is not
   a print stylesheet — report-printable.html is — but a dark page emptying an
   ink cartridge, with the controls printed as dead furniture, is not the right
   answer either. So: white, no chrome, and a line saying where the real
   printable document is. */
@media print{
  :root{--bg:#fff;--panel:#fff;--ink:#16161a;--mute:#5c5c66;--line:#d8d8d2;
  --crit:#a01b12;--high:#9c4a0c;--med:#77530a;--low:#2f4f7d;--info:#5a5a55;--ok:#1c5a41}
  body{background:#fff;color:#16161a}
  .controls,.bar,.editions{display:none}
  .ev pre{max-height:none;overflow:visible}
  .wrap{max-width:none;padding:0}
  .printnote{display:block}
  tr.row{cursor:auto}
}
.printnote{display:none;border:1px solid var(--line);border-left:3px solid var(--med);
padding:10px 14px;margin-bottom:18px;font-size:13px}
.btn{border:1px solid var(--line);background:var(--panel);color:var(--ink);border-radius:8px;
padding:6px 13px;font-size:12.5px;cursor:pointer}
.btn:hover{border-color:var(--ink)}
.count{color:var(--mute);font-size:12.5px;margin-left:auto}
mark{background:rgba(196,85,29,.28);color:inherit;border-radius:2px}
.ev pre.code{white-space:pre;word-break:normal;padding:6px 0;font-size:11.5px;line-height:1.5}
.ev pre.code .cl{display:block;padding:0 11px;white-space:pre-wrap;word-break:break-all}
.ev pre.code .cl i{display:inline-block;min-width:38px;margin-right:10px;text-align:right;
font-style:normal;color:var(--mute);user-select:none}
.ev pre.code .cl.hit{background:rgba(196,85,29,.18);font-weight:600}
.ev pre.code .cl.gap{color:var(--mute);font-style:italic}
.ev .codenote{margin:4px 0 0;font-size:11.5px;color:var(--mute)}
.verdict{display:inline-block;margin-left:6px;padding:0 7px;border-radius:99px;font-size:11px;
border:1px solid var(--line);color:var(--mute);vertical-align:1px}
.verdict.confirmed{color:var(--ok);border-color:var(--ok)}
.verdict.false_positive{color:var(--mute);text-decoration:line-through}
.verdict.needs_review{color:var(--med);border-color:var(--med)}
tr.row.fp td{opacity:.55}
h3.wave{font-size:15px;margin:22px 0 8px}h3.wave .mute{font-weight:400;color:var(--mute);font-size:12.5px}
table.plan td ol{margin:0;padding-left:18px}table.plan td{vertical-align:top}
pre.fixcode{margin:6px 0 0;padding:8px 10px;background:var(--bg);border:1px solid var(--line);
border-radius:6px;font-size:12px;white-space:pre-wrap;word-break:break-all}
span.wave{font-size:11px;font-weight:600;border-radius:99px;padding:1px 8px;border:1px solid var(--line);white-space:nowrap}
span.wave.w0{color:var(--crit);border-color:var(--crit)}span.wave.w1{color:var(--high);border-color:var(--high)}
span.wave.w2{color:var(--med);border-color:var(--med)}span.wave.w3{color:var(--mute)}
.quick{font-size:11px;color:var(--ok);border:1px solid var(--ok);border-radius:99px;padding:0 6px}
.verdict.not_security{color:var(--info);border-color:var(--line);font-style:italic}
.verdict.claude{color:var(--ok);border-color:var(--ok);margin-left:0}
.tool.claude{color:var(--ok);border-color:var(--ok)}
.mute{color:var(--mute)}
.adj{font-size:11px;color:var(--med);margin-top:2px}
.controls.second{margin-top:-4px}
.controls label{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute)}
select{padding:6px 9px;border:1px solid var(--line);border-radius:8px;background:var(--panel);
color:var(--ink);font-size:12.5px;max-width:230px}
select.on{border-color:var(--ink);font-weight:600}
.claudebox{background:var(--panel);border:1px solid var(--line);border-left:3px solid var(--ok);
border-radius:10px;padding:14px 16px;margin:0 0 22px}
.claudebox h2{margin:0 0 4px}
.claudebox .editions{margin-bottom:12px}
.kcards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:12px}
.kcard{border:1px solid var(--line);border-radius:8px;padding:9px 12px;cursor:pointer;background:var(--bg)}
.kcard:hover,.kcard.on{border-color:var(--ink)}
.kcard .n{font-size:22px;font-weight:600;line-height:1.1}
.kcard .l{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute)}
.kcard.confirmed .n{color:var(--ok)}.kcard.needs_review .n{color:var(--med)}
.kcard.false_positive .n,.kcard.not_security .n{color:var(--mute)}
.claudebox table{font-size:12.5px;margin-top:6px}
.cl{border:1px solid var(--line);border-left:3px solid var(--ok);border-radius:6px;
padding:10px 12px;margin-top:12px;background:var(--panel)}
.cl .h{font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--mute);margin-bottom:6px}
.cl p{margin:0 0 8px;max-width:900px}
.cl ol{margin:4px 0 0;padding-left:18px}
.cl pre{margin:6px 0 0;padding:8px 10px;background:var(--bg);border:1px solid var(--line);
border-radius:6px;font-size:12px;white-space:pre-wrap;word-break:break-all}
.sc{margin-top:12px;font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--mute)}
</style></head><body><div class="wrap">
<h1>Security scan</h1>
<div class="sub">__REPO__ · __WHEN__ · __LANGS__ · __DURATION__</div>
<div class="printnote">This is the interactive edition, printed. Its filters and
collapsed detail do not survive the page — open <b>report-printable.html</b> for the
paginated document with every finding in full.</div>
<div class="editions">__EDITIONNOTE__</div>
__WARN__
<div class="cards">
  <div class="card"><div class="n grade" style="color:__GRADECOLOR__">__GRADE__</div><div class="l">Grade</div></div>
  <div class="card"><div class="n" style="color:var(--crit)">__CRIT__</div><div class="l">Critical</div></div>
  <div class="card"><div class="n" style="color:var(--high)">__HIGH__</div><div class="l">High</div></div>
  <div class="card"><div class="n" style="color:var(--med)">__MED__</div><div class="l">Medium</div></div>
  <div class="card"><div class="n">__LOW__</div><div class="l">Low</div></div>
  <div class="card"><div class="n" style="color:var(--ok)">__CORR__</div><div class="l">Corroborated</div></div>
  <div class="card"><div class="n">__SBOM__</div><div class="l">SBOM components</div></div>
</div>
<div class="bar">__BAR__</div>
__CLAUDEPANEL__

<div class="controls">
  <input type="search" id="q" placeholder="Filter by title, file, CWE, CVE, package, rule or tool…">
  <span class="chip on" data-sev="all">All</span>
  <span class="chip" data-sev="critical">Critical</span>
  <span class="chip" data-sev="high">High</span>
  <span class="chip" data-sev="medium">Medium</span>
  <span class="chip" data-sev="low">Low</span>
  <span class="chip" data-sev="info">Info</span>
  <button class="btn" id="xall" type="button">Expand all</button>
  <span class="count" id="count"></span>
</div>
<div class="controls second">
__CATCHIPS__
  <span class="chip" data-corr="1" title="Reported by two or more scanners">2+ scanners only</span>
  <label>Tool <select id="ftool"><option value="">any</option></select></label>
  <span id="claudectl" style="display:none;gap:8px;align-items:center;flex-wrap:wrap">
  <label>Claude <select id="fverdict">
    <option value="any">any</option>
    <option value="confirmed">confirmed</option>
    <option value="needs_review">needs review</option>
    <option value="false_positive">false positive</option>
    <option value="not_security">not a security issue</option>
    <option value="dismissed">false positive or not security (either)</option>
    <option value="unjudged">not judged</option>
    <option value="claude_new">found only by Claude</option>
    <option value="claude_found">found by Claude (all)</option>
    <option value="sev_disagree">Claude rates severity differently</option>
  </select></label>
  <label>Basis <select id="fbasis"><option value="">any</option></select></label>
  <label>Exposure <select id="fexpo"><option value="">any</option></select></label>
  <label id="fwavel" style="display:none">Priority <select id="fwave">
    <option value="">any</option>
    <option value="quick">quick wins</option>
    <option value="0">Wave 0 — fix now</option>
    <option value="1">Wave 1 — this sprint</option>
    <option value="2">Wave 2 — next sprint</option>
    <option value="3">Wave 3 — backlog</option>
    <option value="none">not in the plan</option>
  </select></label>
  </span>
  <span class="chip on" data-w="1" id="wchip" style="display:none" title="Clear location filter"></span>
  <button class="btn" id="reset" type="button">Reset filters</button>
</div>

<div class="overflow"><table id="t">
<thead><tr>
<th data-k="severity">Severity<span class="dir"></span></th>
<th data-k="confidence">Conf.<span class="dir"></span></th>
<th data-k="cvss_score">CVSS<span class="dir"></span></th>
<th data-k="corroboration" title="Which tools reported it">Tools<span class="dir"></span></th>
<th data-k="priority" id="prth" title="Place in Claude's fix plan: rank and wave" style="display:none">Priority<span class="dir"></span></th>
<th data-k="claude" id="clth" title="Claude's verdict, or that Claude found it">Claude<span class="dir"></span></th>
<th data-k="file">Location<span class="dir"></span></th>
<th data-k="title">Finding<span class="dir"></span></th>
<th data-k="category">Type<span class="dir"></span></th>
</tr></thead><tbody id="tb"></tbody></table></div>
<div class="empty" id="empty" style="display:none">Nothing matches that filter.</div>

__FIXPLAN__
<h2>Tool health</h2>
<p class="editions">__HEALTHNOTE__</p>
<div class="overflow"><table><thead><tr>__HEALTHHEAD__</tr></thead>
<tbody>__TOOLROWS__</tbody></table></div>

<h2>Agreement</h2>
<p class="editions">Which tools produced a non-informational finding at each
location, and whether more than one of them did. Tools can agree that a location
is bad while describing different defects, so a corroborated location may hold no
finding that two tools reported. Click a row to list every finding there.
A location resting entirely on a single tool is where to start verifying by hand.</p>
<div class="overflow"><table><thead><tr><th>Location</th><th>Tools</th><th>Agreement</th></tr></thead>
<tbody>__AGREEROWS__</tbody></table></div>

<script>
// Filtering, sorting and expansion live in these variables and nowhere else:
// no browser storage, no cookie, nothing written to the URL. Reloading returns
// the page to exactly the view everyone else sees, which is what makes a link
// to this file mean one thing rather than several. The test suite asserts it.
const DATA = __DATA__;
// finding id -> code block markup, escaped when it was built; empty in report.html
const CODE = __CODE__;
const CODETXT = {};
const SEVO = {critical:0,high:1,medium:2,low:3,info:4};
// How the Claude column sorts: its own finds first, then by how firmly it backs a finding.
const VERDO = {found:0,confirmed:1,needs_review:2,unjudged:3,not_security:4,false_positive:5};
const VLABEL = {confirmed:'confirmed',needs_review:'needs review',false_positive:'false positive',
                not_security:'not a security issue'};
const BLABEL = __BASISLABELS__;
const CL = 'claude';
let fWave='', fSev='all', fCat=null, fCorr=false, fWhere=null, fTool='', fVerdict='any',
    fBasis='', fExpo='', sortK='severity', sortDir=1;
const tb=document.getElementById('tb'), q=document.getElementById('q');
const byId={}; DATA.forEach(r=>{byId[r.id]=r;});

function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
const isClaude=r=>r.tools.indexOf(CL)>=0;
// Claude calls it a non-issue. The row is dimmed, never hidden or left out of a count.
const dismissed=r=>{const v=vclass(r);return v==='false_positive'||v==='not_security';};
const sevDiff=r=>!!(r.triage&&!isClaude(r)&&r.triage.adjusted_severity&&r.triage.adjusted_severity!==r.severity);
// Where a finding stands with Claude, in one word.
function vclass(r){ return isClaude(r)?'found':(r.triage?r.triage.verdict:'unjudged'); }

const VMATCH = {
  any:()=>true,
  confirmed:r=>vclass(r)==='confirmed', needs_review:r=>vclass(r)==='needs_review',
  false_positive:r=>vclass(r)==='false_positive', not_security:r=>vclass(r)==='not_security',
  dismissed:r=>vclass(r)==='false_positive'||vclass(r)==='not_security',
  unjudged:r=>vclass(r)==='unjudged',
  claude_new:r=>isClaude(r)&&!(r.overlaps&&r.overlaps.length),
  claude_found:r=>isClaude(r),
  sev_disagree:sevDiff,
};

function match(r){
  if(fSev!=='all' && r.severity!==fSev) return false;
  if(fCat && r.category!==fCat) return false;
  if(fCorr && r.tools.filter(t=>t!==CL).length<2) return false;
  if(fTool && r.tools.indexOf(fTool)<0) return false;
  if(!VMATCH[fVerdict](r)) return false;
  if(fBasis && !(r.triage&&r.triage.basis===fBasis)) return false;
  if(fExpo && !(r.triage&&r.triage.exposure===fExpo)) return false;
  if(fWave){
    const t=r.triage, inPlan=!!(t&&t.plan_rank);
    if(fWave==='quick' ? !(inPlan&&t.quick_win) : fWave==='none' ? inPlan : !(inPlan&&String(t.wave)===fWave)) return false;
  }
  if(fWhere!==null && (r.host||r.file)!==fWhere) return false;
  const t=q.value.trim().toLowerCase();
  if(!t) return true;
  return (r.title+' '+r.file+' '+r.host+' '+r.tools.join(' ')+' '+r.cwe.join(' ')+' '+
          r.cve.join(' ')+' '+r.ghsa.join(' ')+' '+r.rules.join(' ')+' '+
          ((r.package&&r.package.name)||'')+' '+r.category+' '+
          (r.triage?r.triage.reasoning+' '+(r.triage.verdict||''):'')).toLowerCase().includes(t)
      || codeText(r).includes(t);
}

// The quoted code is searchable too. Its text is taken from the markup once,
// the first time a search needs it.
function codeText(r){
  if(!CODE[r.id]) return '';
  if(CODETXT[r.id]===undefined){
    const d=document.createElement('div'); d.innerHTML=CODE[r.id];
    CODETXT[r.id]=d.textContent.toLowerCase();
  }
  return CODETXT[r.id];
}

// Ties break on severity then confidence, so two rows that compare equal on the
// chosen column keep the order the report is meant to be read in.
function cmp(a,b,k){
  if(k==='severity') return SEVO[a.severity]-SEVO[b.severity];
  if(k==='priority'){
    const x=(a.triage&&a.triage.plan_rank)||1e9, y=(b.triage&&b.triage.plan_rank)||1e9;
    return x-y;
  }
  if(k==='claude') return VERDO[vclass(a)]-VERDO[vclass(b)];
  if(k==='confidence') return b[k]-a[k];
  if(k==='corroboration') return b.tools.filter(t=>t!==CL).length-a.tools.filter(t=>t!==CL).length;
  // A finding without a CVSS vector has no score, not a score of zero: it sorts
  // to the end either way rather than pretending to be the safest thing here.
  if(k==='cvss_score'){
    const x=a.cvss_score==null?-1:a.cvss_score, y=b.cvss_score==null?-1:b.cvss_score;
    return y-x;
  }
  return String(a[k]).localeCompare(String(b[k]));
}

const WAVES = __WAVES__;
const hasPlan = DATA.some(r=>r.triage&&r.triage.plan_rank);
function priorityCell(r){
  const t=r.triage; if(!t||!t.plan_rank) return '<span class="mute">—</span>';
  return '<span class="wave w'+t.wave+'" title="'+esc(WAVES[t.wave]||'')+'">#'+t.plan_rank+' · wave '+t.wave+'</span>'+
    (t.quick_win?' <span class="quick" title="Severe, but under two hours to fix">quick win</span>':'');
}
function claudeCell(r){
  if(isClaude(r)) return '<span class="verdict claude" title="Raised by Claude in its own review">found'+
      (r.overlaps&&r.overlaps.length?' · scanner also flagged':' · new')+'</span>';
  if(!r.triage) return '<span class="mute">—</span>';
  const t=r.triage, why=String(t.reasoning||'').slice(0,240);
  return '<span class="verdict '+t.verdict+'" title="'+esc(why)+'">'+esc(VLABEL[t.verdict]||t.verdict)+'</span> '+
      '<span class="conf mute">'+t.confidence+'</span>'+
      (sevDiff(r)?'<div class="adj" title="Claude rates this differently from the tools">severity → '+esc(t.adjusted_severity)+'</div>':'');
}

function render(){
  const rows=DATA.filter(match).sort((a,b)=>
    cmp(a,b,sortK)*sortDir || cmp(a,b,'severity') || cmp(a,b,'confidence'));
  document.querySelectorAll('th[data-k]').forEach(th=>{
    const on=th.dataset.k===sortK;
    th.querySelector('.dir').textContent = on ? (sortDir===1?' ↓':' ↑') : '';
  });
  tb.innerHTML=rows.map((r,i)=>{
    const loc=r.file?esc(r.file)+(r.start_line?':'+r.start_line:''):'—';
    const tools=r.tools.map(t=>'<span class="tool'+(t===CL?' claude':'')+'">'+esc(t)+'</span>').join('');
    const nsc=r.tools.filter(t=>t!==CL).length;
    return '<tr class="row'+(dismissed(r)?' fp':'')+'" data-i="'+i+'">'+
      '<td><span class="sev '+r.severity+'">'+r.severity+'</span></td>'+
      '<td class="conf">'+r.confidence+'</td>'+
      '<td class="cvss">'+(r.cvss_score!=null?r.cvss_score.toFixed(1):'—')+'</td>'+
      '<td><div class="tools">'+tools+'</div>'+(nsc>1?'<span class="corr">✓ '+nsc+'</span>':'')+'</td>'+
      (hasPlan?'<td>'+priorityCell(r)+'</td>':'')+
      '<td>'+claudeCell(r)+'</td>'+
      '<td><span class="loc">'+loc+'</span></td>'+
      '<td>'+esc(r.title)+'</td>'+
      '<td>'+esc(r.category)+'</td></tr>'+
      '<tr class="detail" id="d'+i+'" style="display:none"><td colspan="9">'+detail(r)+'</td></tr>';
  }).join('');
  document.getElementById('empty').style.display=rows.length?'none':'block';
  document.getElementById('count').textContent=rows.length+' of '+DATA.length+' findings';
  document.getElementById('xall').textContent='Expand all';
  const wc=document.getElementById('wchip');
  wc.style.display=fWhere===null?'none':'';
  wc.textContent=fWhere===null?'':'Location: '+fWhere+' ✕';
  ['ftool','fverdict','fbasis','fexpo','fwave'].forEach(id=>{
    const el=document.getElementById(id); el.classList.toggle('on',el.value!==''&&el.value!=='any');});
  document.querySelectorAll('.kcard').forEach(c=>c.classList.toggle('on',c.dataset.v===fVerdict));
  window.__rows=rows;
}

function claudePanel(r){
  const t=r.triage; if(!t) return '';
  const own=isClaude(r);
  let h='<div class="cl"><div class="h">Claude — '+(own?'found this itself':
      esc(VLABEL[t.verdict]||t.verdict)+' ('+t.confidence+'/100)'+
      (t.basis?' · '+esc(BLABEL[t.basis]||t.basis):''))+'</div>';
  h+='<p>'+esc(t.reasoning||'')+'</p>';
  if(t.attack_path) h+='<p><b>Attack path:</b> '+esc(t.attack_path)+'</p>';
  h+='<div class="kv">';
  const add=(k,v)=>{if(v)h+='<b>'+k+'</b><div>'+v+'</div>';};
  add('Exposure', esc(t.exposure||''));
  add('Exploitability', t.exploitability?t.exploitability+'/5':'');
  add('Effort', esc(t.effort||''));
  if(sevDiff(r)) add('Severity', 'Claude would rate this <b>'+esc(t.adjusted_severity)+'</b>; the tools said '+esc(r.severity));
  if(dismissed(r)) add('Status', 'Claude judged this not a vulnerability — it is still counted and listed here');
  if(t.plan_rank) add('Priority', '<b>#'+t.plan_rank+'</b> in the fix plan — '+esc(WAVES[t.wave]||'')+(t.quick_win?' · <b>quick win</b>':'')+(t.score?' (score '+t.score+')':''));
  if(own) add('Scanners', r.overlaps&&r.overlaps.length
      ? 'also flagged here: '+r.overlaps.map(id=>esc(byId[id]?byId[id].title:id)).join('; ')
      : 'none reported anything at this place — new to the scan');
  h+='</div>';
  if(t.fix_steps&&t.fix_steps.length) h+='<div class="sc">Suggested fix</div><ol>'+t.fix_steps.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ol>'+(t.fix_snippet?'<pre>'+esc(t.fix_snippet)+'</pre>':'');
  return h+'</div>';
}

function detail(r){
  let h='<div class="desc">'+esc(r.description||r.title)+'</div><div class="kv">';
  const add=(k,v)=>{if(v)h+='<b>'+k+'</b><div>'+v+'</div>';};
  const sc=r.tools.filter(t=>t!==CL);
  add('Location', r.file?'<code>'+esc(r.file)+(r.start_line?':'+r.start_line:'')+'</code>':'');
  add('Reported by', isClaude(r)?'Claude (reviewer)':sc.map(esc).join(', ')+(sc.length>1?
      ' — <span class="corr">independently corroborated</span>':' — single source, verify before acting'));
  add('Confidence', r.confidence+'/100');
  add('CWE', r.cwe.map(c=>'<code>'+esc(c)+'</code>').join(' '));
  add('CVE', r.cve.map(c=>'<code>'+esc(c)+'</code>').join(' '));
  add('Advisories', r.ghsa.map(esc).join(' '));
  if(r.package) add('Package','<code>'+esc(r.package.name)+' '+esc(r.package.version||'')+'</code> ('+esc(r.package.ecosystem||'')+')');
  add('Fix', r.fix?'<code>'+esc(r.fix)+'</code>':'');
  add('Rules', r.rules.map(x=>'<code>'+esc(x)+'</code>').join(' '));
  if(r.severity_disagreement.length) add('Note','Tools disagreed on severity: '+r.severity_disagreement.join(', ')+'. The highest is shown.');
  add('Snippet', r.snippet?'<code>'+esc(r.snippet)+'</code>':'');
  if(r.host && r.host!==r.file) add('Host','<code>'+esc(r.host)+'</code>');
  add('CVSS', r.cvss_score!=null
      ? r.cvss_score.toFixed(1)+(r.cvss_vector?' <code>'+esc(r.cvss_vector)+'</code>':'')
      : '');
  h+='</div>';
  // Evidence is what separates a dynamic finding from an opinion: the request
  // that was sent, the answer that came back, and the command that repeats it.
  const blk=(t,body,pre)=>'<div class="ev"><div class="h">'+t+'</div>'+
      (pre?'<pre>'+body+'</pre>':'<p>'+body+'</p>')+'</div>';
  // The full edition lays the same evidence out in CODE[id]; do not show it twice.
  const laidOut=!!CODE[r.id];
  if(laidOut) h+=CODE[r.id];
  if(!laidOut && r.evidence && r.evidence.length) h+=blk('Evidence', r.evidence.map(esc).join('\\n'), 1);
  if(!laidOut && r.request)  h+=blk('Request', esc(r.request), 1);
  if(!laidOut && r.response) h+=blk('Response', esc(r.response), 1);
  if(!laidOut && r.repro)    h+=blk('Reproduce', esc(r.repro), 1);
  if(r.remediation) h+=blk('Recommendation', esc(r.remediation), 0);
  h+=claudePanel(r);
  if(r.references && r.references.length){
    h+='<div class="refs"><div class="h">References</div>'+r.references.map(ref=>
      '<a href="'+esc(ref.url)+'" target="_blank" rel="noopener noreferrer">'+
      '<span class="k">'+esc(ref.kind)+'</span>'+esc(ref.label)+'</a>').join('')+'</div>';
  }
  return h;
}

// Filter controls that depend on what the data holds are built from it: a tool,
// basis or exposure nobody reported is a filter that only ever empties the table.
function fill(id, values, label){
  const el=document.getElementById(id);
  values.forEach(v=>{const o=document.createElement('option'); o.value=v; o.textContent=label?label(v):v; el.appendChild(o);});
}
const hasClaude=DATA.some(r=>r.triage);
fill('ftool', Array.from(new Set([].concat(...DATA.map(r=>r.tools)))).sort());
fill('fbasis', Array.from(new Set(DATA.map(r=>r.triage&&r.triage.basis).filter(Boolean))).sort(), v=>BLABEL[v]||v);
fill('fexpo', Array.from(new Set(DATA.map(r=>r.triage&&r.triage.exposure).filter(Boolean))).sort());
if(hasClaude){ document.getElementById('claudectl').style.display='flex'; }
else { document.getElementById('clth').style.display='none'; }
if(hasPlan){
  document.getElementById('prth').style.display='';
  document.getElementById('fwavel').style.display='';
  sortK='priority'; sortDir=1;      // the triaged report opens in fix order
}
document.getElementById('fwave').addEventListener('change',e=>{fWave=e.target.value; render();});
document.getElementById('ftool').addEventListener('change',e=>{fTool=e.target.value; render();});
document.getElementById('fverdict').addEventListener('change',e=>{fVerdict=e.target.value; render();});
document.getElementById('fbasis').addEventListener('change',e=>{fBasis=e.target.value; render();});
document.getElementById('fexpo').addEventListener('change',e=>{fExpo=e.target.value; render();});

// Cards in the Claude panel are filters too: the count is the way in.
document.querySelectorAll('.kcard').forEach(c=>c.addEventListener('click',()=>{
  fVerdict=(fVerdict===c.dataset.v)?'any':c.dataset.v;
  document.getElementById('fverdict').value=fVerdict;
  render(); document.getElementById('t').scrollIntoView({behavior:'smooth'});
}));

tb.addEventListener('click',e=>{
  const tr=e.target.closest('tr.row'); if(!tr)return;
  const d=document.getElementById('d'+tr.dataset.i);
  d.style.display = d.style.display==='none' ? 'table-row' : 'none';
});
document.querySelectorAll('.chip').forEach(c=>c.addEventListener('click',()=>{
  if(c.dataset.sev!==undefined){
    document.querySelectorAll('.chip[data-sev]').forEach(x=>x.classList.remove('on'));
    c.classList.add('on'); fSev=c.dataset.sev;
  } else if(c.dataset.cat!==undefined){
    const on=c.classList.toggle('on');
    document.querySelectorAll('.chip[data-cat]').forEach(x=>{if(x!==c)x.classList.remove('on');});
    fCat=on?c.dataset.cat:null;
  } else if(c.dataset.w!==undefined){ fWhere=null; } else { fCorr=c.classList.toggle('on'); }
  render();
}));
function resetFilters(){
  fSev='all'; fCat=null; fCorr=false; fWhere=null; fTool=''; fVerdict='any';
  fBasis=''; fExpo=''; fWave=''; q.value='';
  document.querySelectorAll('.chip[data-sev],.chip[data-cat],.chip[data-corr]').forEach(x=>
    x.classList.toggle('on',x.dataset.sev==='all'));
  document.getElementById('ftool').value=''; document.getElementById('fverdict').value='any';
  document.getElementById('fbasis').value=''; document.getElementById('fexpo').value=''; document.getElementById('fwave').value='';
}
document.getElementById('reset').addEventListener('click',()=>{resetFilters(); render();});
document.querySelectorAll('th[data-k]').forEach(th=>th.addEventListener('click',()=>{
  if(sortK===th.dataset.k) sortDir*=-1; else {sortK=th.dataset.k; sortDir=1;}
  render();
}));
// A row of the agreement table shows the findings behind it, whatever filters
// were set: tools agreeing on a place is not the same as two tools reporting
// one defect, so the "2+ scanners only" chip alone would leave these rows empty.
document.querySelectorAll('tr.agree').forEach(tr=>tr.addEventListener('click',()=>{
  resetFilters(); fWhere=tr.dataset.where;
  render(); document.getElementById('t').scrollIntoView({behavior:'smooth'});
}));
document.getElementById('xall').addEventListener('click',e=>{
  const open=e.target.textContent==='Expand all';
  document.querySelectorAll('tr.detail').forEach(d=>d.style.display=open?'table-row':'none');
  e.target.textContent=open?'Collapse all':'Expand all';
});
q.addEventListener('input',render);
render();
</script>
</div></body></html>"""


def claude_panel_html(summary, results):
    """The block under the cards that says what Claude added. Empty without triage."""
    tri = summary.get("triage")
    if not tri:
        return ""
    e = html.escape
    c = tri["counts"]
    unjudged = sum(1 for r in results if CLAUDE not in r["tools"] and not r.get("triage"))
    cards = []
    if tri["has_triage"]:
        cards += [("confirmed", c["confirmed"], "Confirmed"),
                  ("needs_review", c["needs_review"], "Need review"),
                  ("false_positive", c["false_positive"], "False positives"),
                  ("not_security", c["not_security"], "Not security"),
                  ("sev_disagree", tri["severity_disagreements"], "Severity differs")]
    if tri["has_review"]:
        cards.append(("claude_new", tri["found_only_by_claude"], "Only Claude found"))
    if tri["has_triage"]:
        cards.append(("unjudged", unjudged, "Not judged"))
    card_html = "".join(
        f'<div class="kcard {k}" data-v="{k}" title="Filter the table to these"><div class="n">{n}</div>'
        f'<div class="l">{e(label)}</div></div>' for k, n, label in cards)
    facts = [f"model {tri.get('model') or 'default'}", f"{tri.get('duration_seconds', 0)}s"]
    if tri.get("cost_usd") is not None:
        facts.append(f"${tri['cost_usd']:.2f}")
    checks = ""
    if tri.get("checks"):
        rows = "".join(
            f"<tr><td>{e(str(k.get('check')))}</td><td>{'found ' + str(k.get('count')) if k.get('found') else 'nothing found'}</td>"
            f"<td>{e(str(k.get('summary') or ''))}</td></tr>" for k in tri["checks"])
        checks = ('<table><thead><tr><th>Claude check</th><th>Result</th><th>Summary</th></tr></thead>'
                  f"<tbody>{rows}</tbody></table>")
    errs = "".join(f"<li>{e(str(x))}</li>" for x in tri.get("errors", []))
    roles = []
    if tri["has_triage"]:
        roles.append(f'As <b>triage</b> it read this report and annotated {tri["judged"]} scanner '
                     'findings with context, a verdict and a priority; nothing was removed or hidden')
    if tri["has_review"]:
        roles.append(f'As a <b>review tool</b> it read {review_read(summary)} and raised {tri["extra_findings"]} '
                     f'findings ({tri["found_only_by_claude"]} that no scanner reported)')
    return (
        '<div class="claudebox"><h2>Claude</h2>'
        f'<p class="editions">{". ".join(roles)}. Advisory only: the severity column stays the '
        f'tools\'. {e(str(tri.get("backend")))} backend · {e(" · ".join(facts))}. '
        'Click a card to filter; the "Claude" selector below has more.</p>'
        f'<div class="kcards">{card_html}</div>{checks}'
        + (f'<ul class="editions">{errs}</ul>' if errs else "") + "</div>")


def write_html(path, summary, results, snippets=None, fixplan="", triaged=False):
    """The interactive report; with `snippets` (finding id -> code block markup),
    the full edition, which carries each finding's code."""
    full = snippets is not None
    sev = summary["by_severity"]
    total = max(1, summary["total"])
    bar = "".join(
        f'<i style="width:{sev[s] / total * 100:.2f}%;background:var(--{k})"></i>'
        for s, k in (("critical", "crit"), ("high", "high"), ("medium", "med"),
                     ("low", "low"), ("info", "info")) if sev[s]
    ) or '<i style="width:100%;background:var(--ok)"></i>'

    grade_colour = {"A": "var(--ok)", "B": "var(--ok)", "C": "var(--med)",
                    "D": "var(--high)", "F": "var(--crit)"}[summary["grade"]]

    bad = [t for t in summary["tool_status"] if t["status"] not in ("ok", "skipped")]
    warnbox = ""
    if bad:
        names = ", ".join(f"{t['tool']} ({t['status']})" for t in bad)
        warnbox = ('<div class="warnbox"><b>Incomplete coverage.</b> These tools did not '
                   f'finish: {html.escape(names)}. Findings they would have contributed are '
                   'missing, and corroboration counts are correspondingly lower.</div>')

    # The tool-health table reports what the kit actually knows. A static scan
    # times each tool; a dynamic one runs each tool once per host and records
    # how each of those tasks ended. Printing a column of blank durations, or a
    # task count of 1 for everything, would be worse than either.
    dynamic = summary["kit"] == "dastkit"
    if dynamic:
        health_head = "<th>Tool</th><th>Status</th><th>Findings</th><th>Tasks</th><th>Outcomes</th>"
        health_note = ("Every tool, and how its tasks ended. A tool marked failed "
                       "contributed less than it should have, and the corroboration "
                       "counts above are correspondingly lower.")
        rows = "".join(
            f"<tr><td>{html.escape(t['tool'])}</td><td>{html.escape(t['status'])}</td>"
            f"<td>{summary['by_tool'].get(t['tool'], 0)}</td>"
            f"<td>{t.get('tasks', '')}</td>"
            f"<td>{html.escape(str(t.get('detail', '')))}</td></tr>"
            for t in summary["tool_status"])
    else:
        health_head = "<th>Tool</th><th>Status</th><th>Findings</th><th>Duration</th>"
        health_note = ("Every tool and how it finished. A tool that did not "
                       "complete contributed nothing, and the corroboration counts "
                       "above are correspondingly lower.")
        rows = "".join(
            f"<tr><td>{html.escape(t['tool'])}</td><td>{html.escape(t['status'])}</td>"
            f"<td>{summary['by_tool'].get(t['tool'], 0)}</td>"
            f"<td>{t.get('duration', '')}s</td></tr>"
            for t in summary["tool_status"])

    def _agree_row(entry):
        verdict = ('<span class="corr">corroborated</span>' if entry["corroborated"]
                   else "single tool")
        verdict += (f' · {entry["findings"]} finding{"s" if entry["findings"] != 1 else ""}, '
                    f'{entry["multi_tool_findings"]} by 2+ tools')
        return ('<tr class="agree" title="Show the findings at this location" data-where="'
                + html.escape(entry["where"], quote=True) + '">'
                '<td><span class="loc">' + html.escape(entry["where"]) + "</span></td>"
                "<td>" + html.escape(", ".join(entry["tools"])) + "</td>"
                "<td>" + verdict + "</td></tr>")

    agree_rows = "".join(_agree_row(a) for a in summary["agreement"]) or (
        '<tr><td colspan="3">No non-informational findings to compare.</td></tr>')

    # Only the categories that actually occur; a chip for a category the scan
    # could never produce is a filter that always empties the table.
    present = [c for c in STATIC_CATEGORIES + DYNAMIC_CATEGORIES
               if c in summary["by_category"]]
    cat_chips = "\n".join(
        f'  <span class="chip" data-cat="{c}">{html.escape(CATEGORY_LABEL.get(c, c))}</span>'
        for c in present)

    notice = filter_notice(summary)
    if notice:
        warnbox += f'<div class="warnbox">{html.escape(notice)}</div>'

    dyn = is_dynamic(summary)
    if full and dyn:
        edition_note = ("Full edition — interactive, with each finding's captured evidence laid "
                        "out in full: the request, the response, the reproduction command and "
                        "what the tools matched. Search covers the evidence too. "
                        "Nothing is saved: the view resets on reload. It quotes what the target "
                        "returned, which can include session tokens and personal data, so handle "
                        'it like a credential. For the lighter edition see '
                        '<a href="report.html">report.html</a>; for printing or PDF, '
                        '<a href="report-printable.html">report-printable.html</a>.')
    elif full:
        edition_note = ("Full edition — interactive, with the code each finding is about, "
                        "taken from the scanned repository. Search covers the code too. "
                        "Nothing is saved: the view resets on reload. It quotes source "
                        'code, so handle it like the source. For the code-free edition '
                        'see <a href="report.html">report.html</a>; for printing or PDF, '
                        '<a href="report-printable.html">report-printable.html</a>.')
    else:
        edition_note = ("Interactive edition — search, sort and filter below. "
                        "Nothing is saved: the view resets on reload, and no filter state "
                        "leaves this tab. For printing or PDF, open "
                        '<a href="report-printable.html">report-printable.html</a>.')

    if triaged:
        edition_note = ("Triaged edition — the full report with Claude's second look beside every "
                        "finding: a verdict, the reasoning, where it sits in the fix plan and how to "
                        "fix it. It opens in fix order; use the Claude and Priority filters to "
                        "narrow it. Every finding the tools reported is here: Claude only "
                        "annotates, it removes nothing. It quotes "
                        + ("what the target returned, so handle it like a credential. "
                           if dyn else "source code, so handle it like the source. ")
                        + 'Before triage: <a href="report-full.html">report-full.html</a>.')

    def _script_safe(text):
    # Findings quote whatever was actually read: source code for a static
    # scan, whole HTTP responses for a dynamic one. Both carry "</script>",
    # and a captured response also carries "<!--" and "<script". Escaping
    # only the slash is not enough, because "<!--" puts the HTML tokeniser
    # into script-data-escaped state and a following "<script" into
    # double-escaped state, where this block's own "</script>" stops closing
    # it — the rest of the document is then swallowed as script text, the
    # script never parses, and the page renders the summary cards with an
    # empty findings table. Escaping every "<" keeps the tokeniser in plain
    # script-data state from open tag to close. JSON.parse cannot tell the
    # difference: "<" occurs only inside JSON strings.
        return (text.replace("<", "\\u003c").replace("\u2028", "\\u2028")
                    .replace("\u2029", "\\u2029"))

    code = {k: v for k, v in (snippets or {}).items() if v}

    out = HTML_TEMPLATE
    for token, value in [
        ("__KIT__", html.escape(str(summary["kit"]))),
        ("__REPO__", html.escape(str(summary["subject"]))),
        ("__WHEN__", html.escape(when_text(summary))),
        ("__LANGS__", html.escape(str(summary["scope"] or "no stack detected"))),
        ("__CATCHIPS__", cat_chips),
        ("__CLAUDEPANEL__", claude_panel_html(summary, results)),
        ("__FIXPLAN__", fixplan),
        ("__EDITIONNOTE__", edition_note),
        ("__HEALTHHEAD__", health_head),
        ("__HEALTHNOTE__", health_note),
        ("__AGREEROWS__", agree_rows),
        ("__DURATION__", f"{summary.get('duration_seconds', 0)}s"),
        ("__WARN__", warnbox),
        ("__GRADE__", summary["grade"]),
        ("__GRADECOLOR__", grade_colour),
        ("__CRIT__", str(sev["critical"])), ("__HIGH__", str(sev["high"])),
        ("__MED__", str(sev["medium"])), ("__LOW__", str(sev["low"])),
        ("__CORR__", str(summary["corroborated"])),
        ("__SBOM__", str(summary["sbom"]["components"])),
        ("__BAR__", bar), ("__TOOLROWS__", rows),
    ]:
        out = out.replace(token, value)

    # Substituted last and in one pass: the findings and the code quote arbitrary
    # text, and a quoted "__CODE__" must not be expanded by a later replace.
    payload = {"__BASISLABELS__": json.dumps(BASIS_LABEL),
               "__WAVES__": json.dumps({k: f"{v[0]} — {v[1]}" for k, v in WAVES.items()}),
               "__DATA__": _script_safe(json.dumps(results, separators=(",", ":"))),
               "__CODE__": _script_safe(json.dumps(code, separators=(",", ":")))}
    out = re.sub(r"__BASISLABELS__|__WAVES__|__DATA__|__CODE__", lambda m: payload[m.group(0)], out)

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(out)


# ---------------------------------------------------------------------------
# the printable report
# ---------------------------------------------------------------------------
# A second rendering of the same findings, for printing and for export to PDF.
#
# It is a different document, not the interactive one with a print stylesheet
# bolted on. Everything that makes the interactive report useful on screen —
# the search box, the severity chips, the sortable columns, the rows that
# expand — is meaningless once the page stops being a page and becomes paper:
# a filter that cannot be changed is a filter that silently hides evidence, and
# a detail panel that starts collapsed prints as nothing at all.
#
# So this file contains no <script>, no form control and nothing hidden. Every
# finding is laid out in full, in severity order, on a white background, with
# CSS paging that keeps a finding from being split across a page break. What is
# on the screen is exactly what comes out of the printer.

PRINT_CSS = """
table.plan td ol{margin:0;padding-left:16px}table.plan td{vertical-align:top}
pre.fixcode{white-space:pre-wrap;font-size:9pt}.quick{font-size:8pt}h3.wave{font-size:11pt}
@page{size:A4;margin:16mm 15mm 18mm}
:root{color-scheme:light;
--ink:#16161a;--mute:#5c5c66;--line:#d8d8d2;--rule:#26262b;--panel:#f7f7f5;
--crit:#a01b12;--high:#9c4a0c;--med:#77530a;--low:#2f4f7d;--info:#5a5a55;--ok:#1c5a41}
*{box-sizing:border-box}
html{background:#fff}
body{margin:0;background:#fff;color:var(--ink);
font:10.5pt/1.55 "Helvetica Neue",Helvetica,Arial,"Segoe UI",sans-serif;
-webkit-print-color-adjust:exact;print-color-adjust:exact;
text-rendering:optimizeLegibility}
.sheet{max-width:180mm;margin:0 auto;padding:12mm 6mm 24mm}
a{color:#1b4f8f;text-decoration:none}
h1{font-size:19pt;line-height:1.2;margin:0 0 2mm;letter-spacing:-.01em}
h2{font-size:13pt;margin:9mm 0 3mm;padding-bottom:1.5mm;border-bottom:1.5pt solid var(--rule);
break-after:avoid;letter-spacing:-.01em}
h3{font-size:11pt;margin:0 0 1mm;line-height:1.35;break-after:avoid}
h4{font-size:10.5pt;margin:6mm 0 2mm;color:var(--mute);text-transform:uppercase;
letter-spacing:.08em;font-weight:600;break-after:avoid}
p{margin:0 0 2.5mm}
small,.small{font-size:8.5pt}

/* ---- cover ---------------------------------------------------------- */
.cover{break-after:page;padding-top:6mm}
.eyebrow{font-size:9pt;letter-spacing:.16em;text-transform:uppercase;color:var(--mute);
margin-bottom:3mm}
.cover .meta{color:var(--mute);font-size:9.5pt;margin:0 0 8mm}
.gradebox{display:flex;align-items:center;gap:6mm;border:1pt solid var(--line);
border-radius:2mm;padding:5mm 6mm;margin:0 0 6mm;background:var(--panel)}
.gradebox .g{font-size:40pt;font-weight:700;line-height:1;letter-spacing:-.04em}
.gradebox .risk{font-size:9.5pt;color:var(--mute)}
.factsheet{display:grid;grid-template-columns:34mm 1fr;gap:1.2mm 5mm;font-size:9.5pt;
margin:0 0 8mm}
.factsheet b{color:var(--mute);font-weight:500}
.toc{border-top:1pt solid var(--line);padding-top:4mm;font-size:9.5pt;color:var(--mute)}
.toc ol{margin:0;padding-left:5mm}
.toc li{margin-bottom:1mm}
.note{border:1pt solid var(--line);border-left:3pt solid var(--med);border-radius:1.5mm;
background:var(--panel);padding:3.5mm 4.5mm;margin:0 0 6mm;font-size:9.5pt}
.note b{color:var(--ink)}

/* ---- tables --------------------------------------------------------- */
table{width:100%;border-collapse:collapse;margin:0 0 5mm;font-size:9.5pt}
thead{display:table-header-group}
tr{break-inside:avoid}
th{text-align:left;font-size:8pt;text-transform:uppercase;letter-spacing:.07em;
color:var(--mute);font-weight:600;padding:2mm 2.5mm;border-bottom:1pt solid var(--rule)}
td{padding:2mm 2.5mm;border-bottom:.5pt solid var(--line);vertical-align:top}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
tbody tr:last-child td{border-bottom:1pt solid var(--line)}

/* ---- findings ------------------------------------------------------- */
.band{margin-top:7mm}
.f{break-inside:avoid;page-break-inside:avoid;border:.75pt solid var(--line);
border-radius:2mm;padding:4mm 4.5mm;margin:0 0 4mm;background:#fff}
.f.critical{border-left:3pt solid var(--crit)}
.f.high{border-left:3pt solid var(--high)}
.f.medium{border-left:3pt solid var(--med)}
.f.low{border-left:3pt solid var(--low)}
.f.info{border-left:3pt solid var(--info)}
.fh{display:flex;flex-wrap:wrap;align-items:baseline;gap:3mm;margin-bottom:1.5mm;
font-size:8.5pt;color:var(--mute)}
.ref-no{font-weight:700;color:var(--ink);font-variant-numeric:tabular-nums;
letter-spacing:.02em}
.sev{font-weight:700;text-transform:uppercase;letter-spacing:.06em;font-size:8pt}
.sev.critical{color:var(--crit)}.sev.high{color:var(--high)}.sev.medium{color:var(--med)}
.sev.low{color:var(--low)}.sev.info{color:var(--info)}
.corr{color:var(--ok);font-weight:600}
.loc{font-family:ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;font-size:9pt;
color:var(--mute);word-break:break-all;margin:0 0 2mm}
.desc{white-space:pre-wrap;margin:0 0 2.5mm;max-width:150mm}
dl.kv{display:grid;grid-template-columns:28mm 1fr;gap:1mm 4mm;margin:0 0 2.5mm;font-size:9.5pt}
dl.kv dt{color:var(--mute)}
dl.kv dd{margin:0;word-break:break-word}
code{font-family:ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;font-size:9pt;
background:var(--panel);border:.5pt solid var(--line);border-radius:1mm;padding:0 1.2mm}
.ev{margin:0 0 2.5mm}
.ev.claude{border-left:1.2mm solid var(--ok);padding-left:2.5mm}
.ev.claude ol{margin:1mm 0 0;padding-left:5mm;font-size:9.5pt}
.ev h5{margin:0 0 1mm;font-size:8pt;text-transform:uppercase;letter-spacing:.07em;
color:var(--mute);font-weight:600}
.ev pre{margin:0;padding:2mm 2.5mm;background:var(--panel);border:.5pt solid var(--line);
border-radius:1mm;font-family:ui-monospace,"SFMono-Regular",Menlo,Consolas,monospace;
font-size:8pt;line-height:1.45;white-space:pre-wrap;word-break:break-word}
.ev p{margin:0;font-size:9.5pt;max-width:150mm}
.refs{border-top:.5pt solid var(--line);padding-top:2.5mm;margin-top:1mm;font-size:9pt}
.refs h5{margin:0 0 1.5mm;font-size:8pt;text-transform:uppercase;letter-spacing:.07em;
color:var(--mute);font-weight:600}
.refs ul{margin:0;padding-left:4.5mm}
.refs li{margin-bottom:.8mm;break-inside:avoid}
.empty{color:var(--mute);font-style:italic}

/* ---- print ---------------------------------------------------------- */
@media print{
  .sheet{max-width:none;padding:0}
  .screen-only{display:none!important}
  a{color:var(--ink)}
  /* On paper a link is only as good as its address, so the reference list
     carries its URLs. On screen they would be noise, and in an exported PDF
     the anchor is still live, so this is print-only. */
  .refs a::after{content:" · " attr(href);color:var(--mute);font-size:7.5pt;
  word-break:break-all}
  section{break-before:page}
  .cover{break-after:page}
}
/* ---- code (full edition) -------------------------------------------- */
.ev pre.code{white-space:pre;word-break:normal;overflow-wrap:normal;padding:1.5mm 0;
font-size:7.5pt;line-height:1.4}
.ev pre.code .cl{display:block;padding:0 2.5mm;white-space:pre-wrap;word-break:break-all}
.ev pre.code .cl i{display:inline-block;min-width:9mm;margin-right:2mm;text-align:right;
font-style:normal;color:var(--mute);user-select:none}
.ev pre.code .cl.hit{background:rgba(196,85,29,.16);font-weight:600}
.ev pre.code .cl.gap{color:var(--mute);font-style:italic}
.ev .codenote{margin:1mm 0 0;font-size:8pt;color:var(--mute)}
.screen-only{border:1pt dashed var(--line);border-radius:1.5mm;padding:3mm 4mm;
margin:0 0 7mm;font-size:9pt;color:var(--mute);background:var(--panel)}
"""

PRINT_TEMPLATE = """<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security scan — __REPO__ (__EDITION__)</title>
<style>__CSS__</style></head>
<body><div class="sheet">
<div class="screen-only">__NOTE__</div>
__BODY__
</div></body></html>
"""

SEV_LETTER = {"critical": "C", "high": "H", "medium": "M", "low": "L", "info": "I"}


def _p_esc(value):
    return html.escape(str(value if value is not None else ""))


def _p_table(headers, rows, numeric_from=1):
    """A table; columns from `numeric_from` onwards are right-aligned numbers.

    Cells are emitted as given, so a caller may pass markup; headers are escaped.
    """
    def cell(tag, index, content):
        klass = ' class="n"' if index >= numeric_from else ""
        return "<" + tag + klass + ">" + content + "</" + tag + ">"

    head = "".join(cell("th", i, _p_esc(h)) for i, h in enumerate(headers))
    body = "".join(
        "<tr>" + "".join(cell("td", i, str(c)) for i, c in enumerate(row)) + "</tr>"
        for row in rows)
    return "<table><thead><tr>" + head + "</tr></thead><tbody>" + body + "</tbody></table>"


def _p_claude(r):
    """Claude's part in a finding, as its own labelled block."""
    t = r.get("triage")
    if not t:
        return ""
    own = CLAUDE in r["tools"]
    head = ("Claude — raised by its own review"
            + (" (a scanner also flagged this place)" if r.get("overlaps") else " (new to the scan)")
            if own else
            f"Claude — {VERDICT_LABEL.get(t['verdict'], t['verdict'])} ({t['confidence']}/100)"
            + (f" · {BASIS_LABEL.get(t.get('basis'), t['basis'])}" if t.get("basis") else ""))
    parts = [f"<p>{_p_esc(t.get('reasoning') or '')}</p>"]
    if t.get("attack_path"):
        parts.append(f"<p><b>Attack path:</b> {_p_esc(t['attack_path'])}</p>")
    facts = [f"exposure {_p_esc(t.get('exposure') or 'unknown')}",
             f"exploitability {_p_esc(t.get('exploitability'))}/5",
             f"effort {_p_esc(t.get('effort') or '?')}"]
    adj = t.get("adjusted_severity")
    if adj and adj != r["severity"] and not own:
        facts.append(f"Claude would rate it <b>{_p_esc(adj)}</b> (tools: {_p_esc(r['severity'])})")
    if t.get("plan_rank"):
        facts.append(f"fix plan #{_p_esc(t['plan_rank'])}")
    parts.append("<p>" + " · ".join(facts) + "</p>")
    if t.get("fix_steps"):
        parts.append("<p><b>Suggested fix:</b></p><ol>"
                     + "".join(f"<li>{_p_esc(x)}</li>" for x in t["fix_steps"]) + "</ol>")
    return f'<div class="ev claude"><h5>{_p_esc(head)}</h5>{"".join(parts)}</div>'


def _p_finding(ref_no, r, code_html=""):
    sev = r["severity"]
    scanners = [t for t in r["tools"] if t != CLAUDE]
    tools = ", ".join(scanners) if scanners else "Claude (reviewer)"
    corr = (f' · <span class="corr">corroborated by {len(scanners)} tools</span>'
            if len(scanners) > 1 else " · single source")
    loc = (f'{_p_esc(r["file"])}:{r["start_line"]}' if r["start_line"]
           else _p_esc(r["file"])) if r["file"] else "no file location"

    kv = []

    def add(term, value):
        if value:
            kv.append(f"<dt>{_p_esc(term)}</dt><dd>{value}</dd>")

    if r.get("package"):
        pkg = r["package"]
        add("Package", f'<code>{_p_esc(pkg.get("name"))} {_p_esc(pkg.get("version") or "")}</code>'
                       f' ({_p_esc(pkg.get("ecosystem") or "unknown ecosystem")})')
    add("Fixed in", f'<code>{_p_esc(r["fix"])}</code>' if r.get("fix") else "")
    add("Weakness", " ".join(f"<code>{_p_esc(c)}</code>" for c in r["cwe"]))
    add("Vulnerability", " ".join(f"<code>{_p_esc(c)}</code>" for c in r["cve"]))
    add("Advisory", " ".join(f"<code>{_p_esc(g)}</code>" for g in r["ghsa"]))
    add("Reported by", _p_esc(tools))
    add("Rules", " ".join(f"<code>{_p_esc(x)}</code>" for x in r["rules"]))
    # The full edition quotes the code itself, which makes this one-line excerpt
    # redundant there.
    if not code_html:
        add("Evidence", f'<code>{_p_esc(r["snippet"])}</code>' if r.get("snippet") else "")
    add("Host", f'<code>{_p_esc(r["host"])}</code>'
        if r.get("host") and r["host"] != r.get("file") else "")
    if r.get("cvss_score") is not None:
        vector = f' <code>{_p_esc(r["cvss_vector"])}</code>' if r.get("cvss_vector") else ""
        add("CVSS", f'{r["cvss_score"]:.1f} (base){vector}')
    if r["severity_disagreement"]:
        add("Severity", "tools disagreed — " + _p_esc(", ".join(r["severity_disagreement"]))
                        + f"; the highest ({_p_esc(sev)}) is shown")

    refs = ""
    if r.get("references"):
        items = "".join(
            f'<li><a href="{_p_esc(ref["url"])}">{_p_esc(ref["label"])}</a></li>'
            for ref in r["references"])
        refs = f'<div class="refs"><h5>References</h5><ul>{items}</ul></div>'

    desc = r.get("description") or ""
    desc_html = f'<p class="desc">{_p_esc(desc)}</p>' if desc and desc != r["title"] else ""

    # On paper the evidence has to be the evidence, not a link to it: a printed
    # report is often the only artefact that survives the engagement. Long
    # transcripts are cut rather than dropped, and the cut is marked.
    def block(heading, body, preformatted=True):
        if not body:
            return ""
        inner = (f"<pre>{_p_esc(_trunc(body, 1800))}</pre>" if preformatted
                 else f"<p>{_p_esc(body)}</p>")
        return f'<div class="ev"><h5>{_p_esc(heading)}</h5>{inner}</div>'

    evidence = code_html
    if not code_html:     # the full edition has laid the same evidence out above
        evidence += block("Evidence", "\n".join(r.get("evidence") or []))
        evidence += block("Request", r.get("request", ""))
        evidence += block("Response", r.get("response", ""))
        evidence += block("Reproduce", r.get("repro", ""))
    evidence += block("Recommendation", r.get("remediation", ""), preformatted=False)
    evidence += _p_claude(r)

    return (
        f'<article class="f {sev}" id="{_p_esc(ref_no)}">'
        f'<div class="fh"><span class="ref-no">{_p_esc(ref_no)}</span>'
        f'<span class="sev {sev}">{sev}</span>'
        f'<span>confidence {r["confidence"]}/100{corr}</span>'
        f'<span>{_p_esc(r["category"])}</span></div>'
        f'<h3>{_p_esc(r["title"])}</h3>'
        f'<p class="loc">{loc}</p>'
        f"{desc_html}"
        f'<dl class="kv">{"".join(kv)}</dl>'
        f"{evidence}"
        f"{refs}</article>"
    )


def _p_claude_summary(summary):
    tri = summary.get("triage")
    if not tri:
        return ""
    c = tri["counts"]
    out = "<h4>Claude</h4>"
    if tri["has_triage"]:
        rows = [[VERDICT_LABEL[v].capitalize(), c[v]] for v in VERDICT_ORDER]
        rows.append(["Rated at a different severity", tri["severity_disagreements"]])
        out += ("<p>As <b>triage</b>, Claude read the interactive report and annotated "
                f"{tri['judged']} scanner findings with context, a verdict of its own and a "
                "priority. A verdict is advisory: it never changes the tools' severity or "
                "counts, and no finding was removed or hidden.</p>"
                + _p_table(["Verdict on scanner findings", "Findings"], rows))
        if tri["not_judged_over_cap"]:
            out += f"<p>{tri['not_judged_over_cap']} findings were over the cap and were not triaged.</p>"
    if tri["has_review"]:
        out += (f"<p>As a <b>review tool</b>, Claude read {review_read(summary)} and raised "
                f"{tri['extra_findings']} findings of its own: <b>{tri['found_only_by_claude']}</b> "
                f"at places no scanner reported and {tri['found_with_scanners']} where a scanner "
                "also flagged the place.</p>")
    if tri.get("checks"):
        out += _p_table(["Claude check", "Result", "Summary"],
                        [[_p_esc(k.get("check")),
                          f"found {k.get('count')}" if k.get("found") else "nothing found",
                          _p_esc(k.get("summary") or "")] for k in tri["checks"]],
                        numeric_from=99)
    if tri.get("errors"):
        out += "<p>Errors: " + _p_esc("; ".join(map(str, tri["errors"]))) + "</p>"
    return out


def write_printable_html(path, summary, results, snippets=None, fixplan=""):
    """The printable report; with `snippets` (finding id -> code block markup),
    the full edition, which carries each finding's code."""
    full = snippets is not None
    sev = summary["by_severity"]
    grade_colour = {"A": "var(--ok)", "B": "var(--ok)", "C": "var(--med)",
                    "D": "var(--high)", "F": "var(--crit)"}[summary["grade"]]

    # ---- cover ----------------------------------------------------------
    bad = [t for t in summary["tool_status"] if t["status"] not in ("ok", "skipped")]
    coverage = ""
    if bad:
        names = ", ".join(f"{t['tool']} ({t['status']})" for t in bad)
        coverage = ('<div class="note"><b>Incomplete coverage.</b> These tools did not '
                    f"finish: {_p_esc(names)}. Whatever they would have found is missing "
                    "from this report, and the corroboration counts below are "
                    "correspondingly lower.</div>")
    notice = filter_notice(summary)
    if notice:
        coverage += f'<div class="note"><b>Reporting filter.</b> {_p_esc(notice)}</div>'

    kit = KITS.get(summary["kit"], KITS["sastkit"])
    dynamic = summary["kit"] == "dastkit"
    edition = "full" if full else "printable"

    facts = [
        (kit["subject"], summary["subject"]),
        ("Scan timestamp", summary.get("scan_started_at") or "not recorded"),
        ("Report generated", summary["generated_at"]),
        ("Scope tested" if dynamic else "Stack detected",
         summary["scope"] or "nothing recognised"),
        ("Scan duration", f"{summary.get('duration_seconds', 0)}s"),
        ("Findings", f"{summary['total']} after correlation"),
        ("Corroborated", f"{summary['corroborated']} seen by two or more tools"),
    ]
    if summary["cvss_max"] is not None:
        facts.append(("Highest CVSS", f"{summary['cvss_max']:.1f} base, "
                                      f"{summary['cvss_scored']} findings scored"))
    if not dynamic:
        facts.append(("SBOM", f"{summary['sbom']['components']} components inventoried"))
    factsheet = "".join(f"<b>{_p_esc(k)}</b><div>{_p_esc(v)}</div>" for k, v in facts)

    cover = (
        '<div class="cover">'
        f'<div class="eyebrow">{_p_esc(kit["title"])} · security scan report</div>'
        f'<h1>{_p_esc(summary["subject"])}</h1>'
        f'<p class="meta">{_p_esc(when_text(summary))} · {edition} edition</p>'
        '<div class="gradebox">'
        f'<div class="g" style="color:{grade_colour}">{_p_esc(summary["grade"])}</div>'
        f'<div><div><b>Risk score {summary["risk_score"]}/100</b></div>'
        f'<div class="risk">{sev["critical"]} critical · {sev["high"]} high · '
        f'{sev["medium"]} medium · {sev["low"]} low · {sev["info"]} info</div></div></div>'
        f"{coverage}"
        f'<div class="factsheet">{factsheet}</div>'
        '<div class="toc"><b>Contents</b><ol>'
        '<li>Summary — severity, coverage and inventory</li>'
        '<li>Findings — every finding in full, worst first</li>'
        + '<li>How to read this report</li>'
        "</ol></div></div>"
    )

    # ---- summary --------------------------------------------------------
    sev_rows = [[s.title(), sev[s],
                 f"{sev[s] / max(1, summary['total']) * 100:.0f}%"] for s in SEVERITIES]
    sev_rows.append(["<b>Total</b>", f"<b>{summary['total']}</b>", ""])

    cat_rows = []
    for cat, counts in sorted(summary["by_category"].items(),
                              key=lambda kv: -sum(kv[1].values())):
        cat_rows.append([CATEGORY_LABEL.get(cat, cat)] + [counts[s] for s in SEVERITIES]
                        + [sum(counts.values())])

    if dynamic:
        tool_head = ["Tool", "Status", "Findings", "Tasks", "Outcomes"]
        tool_rows = [[t["tool"], t["status"], summary["by_tool"].get(t["tool"], 0),
                      t.get("tasks", ""), _p_esc(t.get("detail", ""))]
                     for t in summary["tool_status"]]
    else:
        tool_head = ["Tool", "Status", "Findings", "Duration"]
        tool_rows = [[t["tool"], t["status"], summary["by_tool"].get(t["tool"], 0),
                      f"{t.get('duration', 0)}s"] for t in summary["tool_status"]]

    agree_rows = [[f'<code>{_p_esc(a["where"])}</code>', _p_esc(", ".join(a["tools"])),
                   "corroborated" if a["corroborated"] else "single tool"]
                  for a in summary["agreement"]]

    eco_rows = [[eco, n] for eco, n in summary["sbom"]["by_ecosystem"].items()]
    file_rows = [[f"<code>{_p_esc(f)}</code>", n] for f, n in summary["top_files"]]

    summary_section = (
        '<section id="summary"><h2>1 · Summary</h2>'
        "<h4>Findings by severity</h4>"
        + _p_table(["Severity", "Findings", "Share"], sev_rows)
        + "<h4>Findings by category</h4>"
        + (_p_table(["Category"] + [s.title() for s in SEVERITIES] + ["Total"], cat_rows)
           if cat_rows else '<p class="empty">No findings.</p>')
        + "<h4>Confidence</h4>"
        + f"<p>{summary['corroborated']} of {summary['total']} findings were reported "
          f"independently by two or more tools. The remaining {summary['single_source']} "
          f"rest on a single tool and should be confirmed before they are acted on. "
          f"Tools disagreed on severity for {summary['disagreements']} findings; the "
          f"highest severity offered is the one shown.</p>"
        + _p_claude_summary(summary)
        + "<h4>Tool health</h4>"
        + _p_table(tool_head, tool_rows, numeric_from=2)
        + "<h4>Agreement by location</h4>"
        + ("<p>Which tools produced a non-informational finding at each location, "
           "and whether more than one of them did. A location resting entirely on "
           "one tool is where verification by hand should start.</p>"
           + _p_table(["Location", "Tools", "Agreement"], agree_rows, numeric_from=99)
           if agree_rows else
           '<p class="empty">No non-informational findings to compare.</p>')
        + ("" if dynamic else
           "<h4>Software bill of materials</h4>"
           + f"<p>{summary['sbom']['components']} components inventoried.</p>"
           + (_p_table(["Ecosystem", "Components"], eco_rows) if eco_rows else ""))
        + (("<h4>Locations with the most findings</h4>"
            + _p_table(["Location", "Findings"], file_rows)) if file_rows else "")
        + "</section>"
    )

    # ---- findings -------------------------------------------------------
    blocks = []
    for severity in SEVERITIES:
        band = [r for r in results if r["severity"] == severity]
        if not band:
            continue
        items = "".join(
            _p_finding(f"{SEV_LETTER[severity]}-{i:02d}", r,
                       snippets.get(r["id"], "") if full else "")
            for i, r in enumerate(band, 1))
        blocks.append(f'<div class="band"><h4>{severity.title()} · {len(band)}</h4>{items}</div>')

    findings_section = (
        '<section id="findings"><h2>2 · Findings</h2>'
        + ("<p>Every finding, worst first. Each carries a reference number "
           "(severity letter and position) so it can be cited from a printed copy.</p>"
           + "".join(blocks) if blocks else
           '<p class="empty">No findings survived correlation and filtering.</p>')
        + "</section>"
    )

    produced = ("Every tool ran in its own container against the live target. Their "
                "native output was normalised into one schema, and findings that "
                "describe the same defect at the same location were correlated into a "
                "single entry — which is why one finding can name several tools."
                if dynamic else
                "Every tool ran in its own container against a read-only copy of the "
                "repository. Their native output was normalised into one schema, and "
                "findings that describe the same defect were correlated into a single "
                "entry — which is why one finding can name several tools.")

    method_section = (
        f'<section id="method"><h2>3 · How to read this report</h2>'
        "<h4>What produced it</h4>"
        f"<p>{produced}</p>"
        "<h4>Confidence</h4>"
        "<p>The confidence score runs 0–100 and combines four things: the severity, "
        "how many independent tools agree, how precise those tools are on the kind of "
        "defect they reported, and whether corroborating evidence exists — a fix "
        "version, a verified credential, a captured response, a CVE. A lone "
        "low-precision tool on a low-severity finding is scored down, not dropped. It "
        "is not a CVSS score and does not replace one: where a tool supplied a CVSS "
        "vector, the base score computed from it is shown alongside.</p>"
        "<h4>References</h4>"
        "<p>Vulnerability identifiers link to the CVE Program record at cve.org and the "
        "NVD entry; advisories link to the GitHub Advisory Database; weakness classes "
        "link to MITRE's CWE. Remediation guidance links to the OWASP Cheat Sheet "
        "Series, MDN or Snyk Learn. Printed copies carry the full address beside each "
        "link.</p>"
        "<h4>What it does not tell you</h4>"
        f"<p>{kit['caveat']}</p>"
        "</section>"
    )

    if full and dynamic:
        note = ("Full edition — the printable report with each finding's captured evidence "
                "(request, response, reproduction) laid out in full. No filters, no scripts. "
                "It quotes what the target returned, which can include session tokens and "
                "personal data, so handle it like a credential. The searchable edition is "
                '<a href="report.html">report.html</a>; the lighter printable one is '
                '<a href="report-printable.html">report-printable.html</a>.')
    elif full:
        note = ("Full edition — the printable report with the code each finding is "
                "about, taken from the scanned repository. No filters, no scripts. "
                "It quotes source code, so handle it like the source. The searchable "
                'edition is <a href="report.html">report.html</a>; the code-free '
                'printable one is <a href="report-printable.html">report-printable.html</a>.')
    else:
        note = ("Printable edition — no filters, no scripts, every finding expanded. "
                "Print it or export it to PDF exactly as it appears. The searchable, "
                'sortable edition is <a href="report.html">report.html</a>.')

    out = PRINT_TEMPLATE
    for token, value in [
        ("__CSS__", PRINT_CSS),
        ("__EDITION__", edition),
        ("__NOTE__", note),
        ("__REPO__", _p_esc(summary["subject"])),
        ("__BODY__", cover + summary_section + findings_section
                     + (f'<section id="fixplan">{fixplan}</section>' if fixplan else "")
                     + method_section),
    ]:
        out = out.replace(token, value)

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(out)


# ---------------------------------------------------------------------------
# scan time and the severity filter
# ---------------------------------------------------------------------------

def when_text(summary):
    """The line that dates a report: when the scan ran, and when this was written.

    They differ whenever a report is regenerated from an old run, and a reader
    comparing two reports needs the first, not the second.
    """
    scanned = summary.get("scan_started_at")
    if scanned:
        return f"scanned {scanned} · report generated {summary['generated_at']}"
    return f"generated {summary['generated_at']}"


def parse_severities(value):
    """'critical,high' / 'critical high' / 'all' -> a set of severities."""
    words = [w for w in re.split(r"[\s,]+", (value or "").strip().lower()) if w]
    if not words or "all" in words:
        return set(SEVERITIES)
    unknown = [w for w in words if w not in SEVERITIES]
    if unknown:
        raise ValueError(f"unknown severity {unknown[0]!r}; use "
                         f"{', '.join(SEVERITIES)} or all")
    return set(words)


def filter_notice(summary):
    """One sentence saying what the severity filter left out, or '' if nothing.

    A report that silently omits findings reads as a clean bill of health, so the
    omission is stated on every edition of it.
    """
    flt = summary.get("filter") or {}
    hidden = flt.get("hidden") or {}
    total = sum(hidden.values())
    if not total:
        return ""
    parts = ", ".join(f"{hidden[s]} {s}" for s in SEVERITIES if hidden.get(s))
    shown = ", ".join(flt.get("severities") or [])
    return (f"This report shows {shown} findings only. {total} further finding"
            f"{'s' if total != 1 else ''} ({parts}) below the reporting level "
            f"{'are' if total != 1 else 'is'} not shown; the raw tool output still "
            "holds them.")


# ---------------------------------------------------------------------------
# code snippets — report-full.html
# ---------------------------------------------------------------------------
# The tools disagree about what a snippet is: some quote the matched line, some a
# few lines either side, some nothing at all. So the full report does not use
# theirs. It reads the code itself from the repository, mounted read-only, and
# shows the same window for every finding, whichever tool raised it.

_MAX_SOURCE_BYTES = 2_000_000

# ---------------------------------------------------------------------------
# masking sensitive data
# ---------------------------------------------------------------------------
# A report that prints every leaked secret in clear text is itself a leak. Nothing
# sensitive is shown in full anywhere a report is written: a value that matches a
# rule keeps a few characters at each end around the marker, enough to recognise it
# and find it in the source, too little to reconstruct it:
#
#     eyJhbGciOiJIUzI1NiJ9...   ->   ey[REDACTED]Q4
#
# Three layers, from most to least specific:
#   * rules      config/sensitive-data.toml — formats such as PESEL, JWT, card
#                numbers; read from --sensitive-rules, editable by the operator.
#                Applied to every string of every finding and to every code line.
#   * headers    Authorization / Cookie / API-key style HTTP headers.
#   * flagged    on a line a secrets tool flagged, whatever looks like a value
#                after `=`/`:` or between quotes, and the body of PEM key blocks.
# Masking is applied to the finding records themselves before any report is
# written, so no output format can print what another one hid.

REDACTED = "[REDACTED]"
DEFAULT_REVEAL = 2


def mask_value(value, reveal=DEFAULT_REVEAL):
    """`value` with all but `reveal` characters at each end replaced by the marker.

    Never shows more than 1/10 of the value per side, so a short value is masked
    entirely: 2 visible characters on each side needs at least 20 characters.
    """
    v = str(value)
    k = min(max(0, int(reveal)), len(v) // 10)
    return REDACTED if k < 1 else v[:k] + REDACTED + v[-k:]


def _digits(text):
    return [int(c) for c in str(text) if c.isdigit()]


def _v_pesel(text):
    d = _digits(text)
    if len(d) != 11:
        return False
    w = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    return (10 - sum(a * b for a, b in zip(d, w)) % 10) % 10 == d[10]


def _v_nip(text):
    d = _digits(text)
    if len(d) != 10:
        return False
    c = sum(a * b for a, b in zip(d, (6, 5, 7, 2, 3, 4, 5, 6, 7))) % 11
    return c != 10 and c == d[9]


def _v_luhn(text):
    d = _digits(text)
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _v_iban(text):
    s = re.sub(r"\s", "", str(text)).upper()
    if not 15 <= len(s) <= 34 or not s.isalnum():
        return False
    return int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


VALIDATORS = {"pesel": _v_pesel, "nip": _v_nip, "luhn": _v_luhn, "iban": _v_iban}

# What passes for a credential on a line that has already been flagged as holding
# one: the value after `=` or `:`, a quoted string, or a long token that mixes
# letters and digits. Keys and surrounding syntax stay readable.
_FLAGGED_PATTERNS = [
    re.compile(r"""(?P<pre>[=:]\s*["']?)(?P<v>[^\s"',;]{6,})"""),
    re.compile(r"""(?P<pre>["'])(?P<v>[^"'\s]{8,})(?=["'])"""),
    re.compile(r"""(?P<pre>)(?P<v>\b(?=[A-Za-z_\-]*\d)(?=[A-Za-z\d_\-]*[A-Za-z])"""
               r"""[A-Za-z\d_\-+/]{16,}\b)"""),
]

# A captured HTTP exchange carries credentials as readily as source does: session
# cookies, bearer tokens, API keys. Masked by header name wherever the header
# appears (a response, a request, a `curl -H` in a reproduction command).
_SENSITIVE_HEADER = re.compile(
    r"""(?P<pre>\b(?:set-cookie|cookie|authorization|proxy-authorization|x-api-key|"""
    r"""x-auth-token|x-csrf-token|x-xsrf-token)\s*:\s*)(?P<v>[^\r\n'"]+)""", re.I)

_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")


class Rule:
    def __init__(self, rid, pattern, group=None, validator=None, reveal=None, flags=""):
        self.id = rid
        self.group = group
        self.validator = VALIDATORS[validator] if validator else None
        self.reveal = reveal
        bits = re.I if "i" in (flags or "") else 0
        self.rx = re.compile(pattern, bits)
        if group and group not in self.rx.groupindex:
            raise ValueError(f"rule {rid!r}: pattern has no group named {group!r}")


def load_rules(path):
    """Rules from a TOML file. Raises ValueError on anything wrong with it.

    A broken rule must stop the run: skipping it would quietly mask less than the
    operator believes, and for a masking rule that is the dangerous direction.
    """
    import tomllib
    try:
        with open(path, "rb") as fh:
            doc = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"cannot read sensitive-data rules {path}: {exc}") from exc
    rules, seen = [], set()
    for i, raw in enumerate(doc.get("rule", []) or [], 1):
        rid = str(raw.get("id") or f"#{i}")
        if rid in seen:
            raise ValueError(f"{path}: duplicate rule id {rid!r}")
        seen.add(rid)
        if not raw.get("enabled", True):
            continue
        if not raw.get("pattern"):
            raise ValueError(f"{path}: rule {rid!r} has no pattern")
        validator = raw.get("validator") or None
        if validator and validator not in VALIDATORS:
            raise ValueError(f"{path}: rule {rid!r}: unknown validator {validator!r} "
                             f"(known: {', '.join(sorted(VALIDATORS))})")
        reveal = raw.get("reveal")
        if reveal is not None and (not isinstance(reveal, int) or reveal < 0):
            raise ValueError(f"{path}: rule {rid!r}: reveal must be a whole number >= 0")
        try:
            rules.append(Rule(rid, raw["pattern"], raw.get("group"), validator, reveal,
                              raw.get("flags", "")))
        except re.error as exc:
            raise ValueError(f"{path}: rule {rid!r}: bad regular expression: {exc}") from exc
        except ValueError as exc:
            raise ValueError(f"{path}: {exc}") from exc
    return rules


class Masker:
    def __init__(self, rules=(), reveal=DEFAULT_REVEAL):
        self.rules = list(rules)
        self.reveal = reveal

    def _hide(self, value, reveal=None):
        return mask_value(value, self.reveal if reveal is None else reveal)

    def _apply_rule(self, rule, text):
        def sub(m):
            whole = m.group(0)
            if REDACTED in whole:
                return whole
            if rule.group and m.group(rule.group) is not None:
                a, b = m.span(rule.group)
                a, b = a - m.start(), b - m.start()
            else:
                a, b = 0, len(whole)
            value = whole[a:b]
            if REDACTED in value or (rule.validator and not rule.validator(value)):
                return whole
            return whole[:a] + self._hide(value, rule.reveal) + whole[b:]
        return rule.rx.sub(sub, text)

    def mask_text(self, text):
        """Rules and sensitive headers: safe to run over any text, flagged or not."""
        if not text:
            return text
        text = _SENSITIVE_HEADER.sub(
            lambda m: m.group("pre") + self._hide(m.group("v").strip())
            if REDACTED not in m.group("v") else m.group(0), text)
        for rule in self.rules:
            text = self._apply_rule(rule, text)
        return text

    def mask_line(self, line):
        """A line known to hold a credential: the rules, then anything value-shaped."""
        line = self.mask_text(line)
        for pat in _FLAGGED_PATTERNS:
            line = pat.sub(
                lambda m: m.group(0) if REDACTED in m.group("v")
                else m.group("pre") + self._hide(m.group("v")), line)
        return line

    def mask_headers(self, line):
        return _SENSITIVE_HEADER.sub(
            lambda m: m.group(0) if REDACTED in m.group("v")
            else m.group("pre") + self._hide(m.group("v").strip()), line)


# Rules come from config/sensitive-data.toml via --sensitive-rules. Without it the
# built-in floor (headers, flagged-line values, PEM bodies) still applies.
MASKER = Masker()


def set_masker(masker):
    global MASKER
    MASKER = masker


def redact_line(line):
    return MASKER.mask_line(line)


def pem_body_lines(src):
    """Indexes (0-based) of the lines inside a PEM private-key block."""
    inside, out = False, set()
    for i, text in enumerate(src):
        if inside:
            if _PEM_END.search(text):
                inside = False
            else:
                out.add(i)
        elif _PEM_BEGIN.search(text) and not _PEM_END.search(text):
            inside = True
    return out


def _mask_pem_line(text):
    stripped = text.strip()
    if not stripped:
        return text
    indent = text[:len(text) - len(text.lstrip())]
    return indent + MASKER._hide(stripped)


# Fields of a finding that can carry sensitive text, and the ones that are
# identifiers and are left alone.
_TEXT_KEYS = ("title", "description", "fix", "remediation", "request", "response",
              "repro", "url", "snippet", "evidence", "extra", "triage")


def _walk(obj, fn):
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_walk(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: _walk(v, fn) for k, v in obj.items()}
    return obj


def sanitize_findings(results, masker=None):
    """Mask every finding in place, and return how many fields changed.

    Secrets findings (and CWE-798 ones) get the stronger line treatment on the
    free text that quotes code: the tool's `snippet` and its evidence. Everything
    else gets the rules. Idempotent, so it is safe to run again after Claude has
    added text to a finding.
    """
    m = masker or MASKER
    changed = 0
    for r in results:
        secret = r.get("category") == "secrets" or "CWE-798" in (r.get("cwe") or [])
        for key in _TEXT_KEYS:
            if key not in r or not r[key]:
                continue
            fn = m.mask_line if (secret and key in ("snippet", "evidence")) else m.mask_text
            before = r[key]
            r[key] = _walk(before, fn)
            changed += r[key] != before
    return changed


def sanitize_sarif_runs(runs, masker=None):
    """Mask the tools' own SARIF (merged.sarif), which quotes matched code verbatim."""
    m = masker or MASKER
    out = []
    for run in runs:
        driver = ((run.get("tool") or {}).get("driver") or {})
        name = str(driver.get("name") or "").lower()
        secrets_tool = CATEGORY_OF_TOOL.get(name) == "secrets"
        run = copy.deepcopy(run)
        for res in run.get("results", []) or []:
            for loc in res.get("locations", []) or []:
                reg = (loc.get("physicalLocation") or {}).get("region") or {}
                for node in (reg.get("snippet"), reg.get("contextRegion", {}).get("snippet")
                             if isinstance(reg.get("contextRegion"), dict) else None):
                    if isinstance(node, dict) and isinstance(node.get("text"), str):
                        node["text"] = (m.mask_line if secrets_tool else m.mask_text)(node["text"])
            msg = res.get("message")
            if isinstance(msg, dict):
                res["message"] = _walk(msg, m.mask_text)
            if "properties" in res:
                res["properties"] = _walk(res["properties"], m.mask_text)
        out.append(run)
    return out


class SourceTree:
    """Read-only access to the scanned repository, confined to it.

    Finding paths come from tool output, and the repository is untrusted: a
    symlink inside it can point anywhere the container can read. Every path is
    resolved and must still be inside the root, or it is treated as absent.
    """

    def __init__(self, root):
        self.root = os.path.realpath(root) if root and os.path.isdir(root) else ""
        self._cache = {}

    def available(self):
        return bool(self.root)

    def lines(self, rel):
        if not self.root or not rel:
            return None
        if rel in self._cache:
            return self._cache[rel]
        result = None
        path = os.path.realpath(os.path.join(self.root, rel))
        inside = path == self.root or path.startswith(self.root + os.sep)
        try:
            if inside and os.path.isfile(path) and os.path.getsize(path) <= _MAX_SOURCE_BYTES:
                with open(path, "rb") as fh:
                    data = fh.read()
                if b"\0" not in data[:4096]:          # not a binary file
                    result = data.decode("utf-8", errors="replace").splitlines()
        except OSError:
            result = None
        self._cache[rel] = result
        return result


def _locate_package(lines, name):
    """Line of the first mention of a package, for a finding that has none.

    A dependency finding points at a lockfile, not at a line of it; the line that
    names the package is the closest thing to a location there is.
    """
    if not name:
        return 0
    needle = str(name).lower()
    for i, text in enumerate(lines, 1):
        if needle in text.lower():
            return i
    return 0


def secret_line_set(results):
    """(file, line) for every line some secrets finding flagged.

    A leaked key is rarely shown only under the finding that is about it: the
    Dockerfile that bakes it in is also a misconfiguration finding, and the lines
    around a different finding in the same file are context that includes it. So
    masking follows the *line*, whichever finding happens to be displaying it.
    """
    lines = set()
    for r in results:
        if r.get("category") != "secrets" and "CWE-798" not in (r.get("cwe") or []):
            continue
        start = int(r.get("start_line") or 0)
        if r.get("file") and start:
            end = max(int(r.get("end_line") or 0), start)
            lines.update((r["file"], n) for n in range(start, min(end, start + 200) + 1))
    return lines


def build_snippet(r, tree, context, max_lines, redact, secret_lines=frozenset()):
    """The code a finding is about, as a dict, or None when there is none to show.

    {"path", "first", "lines": [(number, text, is_finding_line)], "note"}
    """
    path = r.get("file") or ""
    src = tree.lines(path) if path else None
    start = int(r.get("start_line") or 0)
    end = max(int(r.get("end_line") or 0), start)
    notes = []

    if src is not None:
        if not start and r.get("package"):
            start = end = _locate_package(src, (r["package"] or {}).get("name"))
            if start:
                notes.append("line located by package name — the tool gave none")
        if not start:
            return None
        start = min(start, len(src)) or 1
        end = min(max(end, start), len(src))
        if end - start + 1 > max_lines:
            end = start + max_lines - 1
            notes.append(f"showing the first {max_lines} lines of the flagged range")
        first, last = max(1, start - context), min(len(src), end + context)
        own = r.get("category") == "secrets" or "CWE-798" in (r.get("cwe") or [])
        rows, masked = [], False
        pem = pem_body_lines(src) if redact else set()
        for n in range(first, last + 1):
            text = src[n - 1]
            if redact:
                if n - 1 in pem:
                    out = _mask_pem_line(text)
                elif own or (path, n) in secret_lines:
                    out = MASKER.mask_line(text)
                else:
                    out = MASKER.mask_text(text)      # the rules, on every line shown
                masked = masked or out != text
                text = out
            rows.append((n, text, start <= n <= end))
        if masked:
            notes.append("credential values masked")
        return {"path": path, "first": first, "lines": rows, "note": "; ".join(notes),
                "from_source": True}

    # No source to read — a report regenerated after the repository moved. Fall
    # back to whatever the tool itself captured, and say that is what this is.
    captured = (r.get("snippet") or "").strip("\n")
    if not captured:
        return None
    own_secret = r.get("category") == "secrets" or "CWE-798" in (r.get("cwe") or [])
    mask = MASKER.mask_line if own_secret else MASKER.mask_text
    rows = [((start + i) if start else 0, mask(text) if redact else text, True)
            for i, text in enumerate(captured.splitlines()[:max_lines])]
    return {"path": path, "first": start, "lines": rows,
            "note": "captured by the tool; the source tree was not available",
            "from_source": False}


def render_snippet(snip):
    """A snippet as report markup. Every character of code is escaped."""
    if not snip:
        return ""
    out = []
    for number, text, hit in snip["lines"]:
        label = str(number) if number else ""
        cls = " gap" if hit == "gap" else (" hit" if hit else "")
        out.append(f'<span class="cl{cls}"><i>{label}</i>'
                   f'{html.escape(text)}</span>')
    first = snip["lines"][0][0] if snip["lines"] else 0
    last = snip["lines"][-1][0] if snip["lines"] else 0
    span = f":{first}-{last}" if first and last and first != last else (f":{first}" if first else "")
    note = f'<p class="codenote">{html.escape(snip["note"])}</p>' if snip.get("note") else ""
    heading = snip.get("title") or f'Code — {snip["path"]}{span}'
    return (f'<div class="ev"><h5>{html.escape(heading)}</h5>'
            f'<pre class="code">{"".join(out)}</pre>{note}</div>')


def redact_evidence_line(line):
    return MASKER.mask_headers(line)


def build_evidence_snippet(r, max_lines, redact):
    """A dynamic finding's captured evidence as one block, or None when it has none.

    Same shape as a code snippet, so one renderer and one searcher serve both: the
    request, the response, the reproduction command and the strings the tools
    matched, each section numbered from 1, with the response lines that contain a
    matched string highlighted.
    """
    evidence = [e for e in (r.get("evidence") or []) if str(e).strip()]
    sections = [("Request", r.get("request") or ""), ("Response", r.get("response") or ""),
                ("Reproduce", r.get("repro") or "")]
    if not evidence and not any(text.strip() for _n, text in sections):
        return None
    needles = [e.strip().lower() for e in evidence if len(e.strip()) >= 4]
    secret = r.get("category") == "secrets" or "CWE-798" in (r.get("cwe") or [])
    rows, notes, masked, clipped = [], [], False, False

    def add_section(name, lines, hit_test=None):
        nonlocal masked, clipped
        if not lines:
            return
        rows.append((0, name, "gap"))
        if len(lines) > max_lines:
            lines, clipped = lines[:max_lines], True
        for n, text in enumerate(lines, 1):
            text = text[:600]
            if redact:
                out = MASKER.mask_line(text) if secret else MASKER.mask_text(text)
                masked = masked or out != text
                text = out
            rows.append((n, text, bool(hit_test and hit_test(text))))

    for name, text in sections:
        hit = (lambda t: any(nd in t.lower() for nd in needles)) if name == "Response" else None
        add_section(name, text.splitlines(), hit)
    add_section("Matched by the tools", [str(e) for e in evidence])
    if clipped:
        notes.append(f"long sections cut to their first {max_lines} lines")
    if masked:
        notes.append("credential-bearing headers and values masked")
    where = r.get("url") or r.get("host") or r.get("file") or ""
    return {"path": where, "first": 1, "lines": rows, "note": "; ".join(notes),
            "from_source": False, "title": f"Evidence — {where}" if where else "Evidence"}


def build_snippets(results, tree, context, max_lines, redact, secret_lines=frozenset(),
                   dynamic=False):
    """finding id -> markup, for every finding that has code (or evidence) to show."""
    if dynamic:
        return {r["id"]: render_snippet(build_evidence_snippet(r, max_lines, redact))
                for r in results}
    return {r["id"]: render_snippet(build_snippet(r, tree, context, max_lines, redact,
                                                  secret_lines))
            for r in results}


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Claude (optional): one more reviewer, in two roles that are kept apart
# ---------------------------------------------------------------------------
# Two optional roles, kept apart. triage/triage.py runs either, in its own container.
#
#   Review tool  Claude reads the whole repository (read-only) and raises findings
#                no scanner did, run with the scanners before aggregation. It writes
#                findings/claude-review.json (--claude-review). They are findings of a
#                tool called `claude`, shown beside semgrep's and bearer's: the tool
#                filter isolates them, and "found only by Claude" is the ones no
#                scanner reported within a few lines.
#   Triage       After the first aggregation Claude reads report-full.html and
#                nothing else, and writes findings/triage.json (--triage): for each
#                finding a verdict, context, exposure/exploitability/effort and a
#                fix, plus a fix plan. These are annotations keyed by finding id,
#                attached under `triage`, apart from the scanners' own data. They
#                never add, remove, hide or re-count a finding, and never change
#                the tools' severity, confidence or corroboration.
#
# Nothing Claude says takes a finding out of a report or a count, or changes the
# --fail-on gate: that is decided on the tools' findings alone.

CLAUDE = "claude"
VERDICT_ORDER = ("confirmed", "needs_review", "false_positive", "not_security")
VERDICT_LABEL = {"confirmed": "confirmed", "needs_review": "needs review",
                 "false_positive": "false positive", "not_security": "not a security issue"}
BASIS_LABEL = {"traced_to_sink": "traced to a sink", "live_secret": "live-looking secret",
               "shipped_dependency": "dependency ships", "test_or_example": "test or example code",
               "placeholder": "placeholder value", "unreachable": "unreachable",
               "sanitized": "sanitised / mitigated", "not_security": "no security consequence",
               "insufficient_context": "not enough context",
               # dynamic scans
               "exploit_evidenced": "behaviour shown in the evidence",
               "config_observed": "misconfiguration observed",
               "exposed_data": "sensitive data exposed",
               "version_inference": "inferred from a version banner only",
               "benign_by_design": "public or benign by design",
               "tool_artifact": "WAF, CDN or catch-all artefact"}
OVERLAP_LINES = 3   # a Claude finding this close to a scanner's, in the same file, is the same place

WAVES = {0: ("Wave 0 — fix now", "critical and reachable from outside, or trivially exploitable"),
         1: ("Wave 1 — this sprint", "other critical and high findings"),
         2: ("Wave 2 — next sprint", "medium findings"),
         3: ("Wave 3 — backlog", "low and informational findings")}


def _load_doc(path, key):
    data = read_json(path) if path and os.path.isfile(path) else None
    return data if isinstance(data, dict) and key in data else None


def load_triage(path):
    return _load_doc(path, "verdicts")


def load_review(path):
    return _load_doc(path, "extra_findings")


def _ai_finding(f):
    """A finding Claude raised itself, in the shape every renderer expects."""
    sev = f.get("severity") if f.get("severity") in SEVERITIES else "medium"
    cwe = [f["cwe"]] if f.get("cwe") else []
    # A dynamic finding names a host and a URL rather than a file and a line.
    url = f.get("url", "")
    host = f.get("host") or (_host_of(url) if url else "")
    dynamic = bool(host or url)
    return {
        "id": f["id"], "category": f.get("category", "web" if dynamic else "sast"),
        "title": f["title"],
        "description": f.get("reasoning", ""), "severity": sev,
        "confidence": 70, "corroboration": 1, "tools": [CLAUDE],
        "file": f.get("file") or url or host, "start_line": int(f.get("line") or 0),
        "end_line": int(f.get("line") or 0), "cwe": cwe, "cve": [], "ghsa": [],
        "package": None, "fix": "", "help_uri": "",
        "snippet": f.get("evidence", ""), "severity_disagreement": [],
        "rules": [f"{CLAUDE}:{f.get('check', 'review')}"],
        "host": host, "url": url,
        "evidence": [f["evidence"]] if dynamic and f.get("evidence") else [],
        "request": "", "response": "",
        "repro": "", "remediation": " ".join(f.get("fix_steps", [])),
        "cvss_vector": "", "cvss_score": None, "refs": [], "references": [],
    }


def _overlaps(ai, scanner_results):
    """Ids of scanner findings at the place Claude's finding is about."""
    if not ai["file"]:
        return []
    if ai.get("host"):
        # Dynamic: the same system, and the same URL when both name one.
        return [r["id"] for r in scanner_results
                if CLAUDE not in r["tools"] and r.get("host") == ai["host"]
                and (not ai.get("url") or not r.get("url") or r["url"] == ai["url"])]
    return [r["id"] for r in scanner_results
            if r["file"] == ai["file"] and CLAUDE not in r["tools"]
            and (not ai["start_line"] or not r["start_line"]
                 or abs(r["start_line"] - ai["start_line"]) <= OVERLAP_LINES)]


def apply_review(results, rev):
    """Add the findings Claude raised as a review tool, each with `overlaps`, the
    scanner findings at the same place, so "found only by Claude" can be told from
    "found by Claude and by a scanner". Returns the number added."""
    have = {r["id"] for r in results}
    scanner_results = list(results)
    added = 0
    for f in rev.get("extra_findings", []):
        if f.get("id") and f["id"] not in have:
            r = _ai_finding(f)
            r["overlaps"] = _overlaps(r, scanner_results)
            r["triage"] = {"verdict": "confirmed", "basis": "traced_to_sink", "confidence": 70,
                           "reasoning": f.get("reasoning", ""), "attack_path": "",
                           "exposure": f.get("exposure", "unknown"),
                           "exploitability": f.get("exploitability", 3),
                           "effort": f.get("effort", "M"), "adjusted_severity": None,
                           "fix_steps": f.get("fix_steps", []), "fix_snippet": ""}
            results.append(r)
            added += 1
    results.sort(key=lambda r: (SEV_RANK[r["severity"]], -r["confidence"], r["file"]))
    return added


TRIAGE_FIELDS = ("verdict", "basis", "confidence", "reasoning", "attack_path", "exposure",
                 "exploitability", "effort", "adjusted_severity", "fix_steps", "fix_snippet",
                 "score", "plan_rank", "wave", "quick_win")


def apply_triage(results, tri):
    """Attach Claude's annotations to the findings they name. Nothing else: a
    verdict for an id the report does not have is ignored, and no finding is
    added, removed or hidden. Returns how many were annotated."""
    verdicts = tri.get("verdicts", {})
    n = 0
    for r in results:
        if CLAUDE in r["tools"]:
            continue   # Claude's own findings carry the review's reasoning instead
        r.pop("triage", None)
        v = verdicts.get(r["id"])
        if v:
            r["triage"] = {k: v.get(k) for k in TRIAGE_FIELDS}
            n += 1
    return n


def claude_status(tool, meta, produced, over_cap=0):
    """The tool-health row for a Claude role: judged by the same rule as any tool."""
    errors = meta.get("errors") or []
    if errors and not produced:
        status = "failed"
    elif errors or over_cap:
        status = "incomplete"
    else:
        status = "ok"
    row = {"tool": tool, "status": status, "duration": meta.get("duration_seconds", 0)}
    if errors:
        row["detail"] = "; ".join(str(e) for e in errors)[:300]
    return row


def claude_summary(results, review, tri):
    """What Claude adds, as numbers. Either source may be absent."""
    rm = (review or {}).get("meta", {})
    tm = (tri or {}).get("meta", {})
    judged = [r for r in results if r.get("triage") and CLAUDE not in r["tools"]]
    found = [r for r in results if CLAUDE in r["tools"]]
    counts = {v: sum(1 for r in judged if r["triage"]["verdict"] == v) for v in VERDICT_ORDER}
    return {
        "has_review": review is not None, "has_triage": tri is not None,
        "backend": tm.get("backend") or rm.get("backend"),
        "model": tm.get("model") or rm.get("model"), "counts": counts,
        "judged": len(judged), "triaged": tm.get("triaged"),
        "requested": tm.get("requested"),
        "not_judged_over_cap": tm.get("not_triaged_over_cap", 0),
        "severity_disagreements": sum(
            1 for r in judged
            if r["triage"].get("adjusted_severity") not in (None, "", r["severity"])),
        "extra_findings": len(found),
        "found_only_by_claude": sum(1 for r in found if not r.get("overlaps")),
        "found_with_scanners": sum(1 for r in found if r.get("overlaps")),
        "checks": rm.get("checks", []),
        "errors": list(rm.get("errors", [])) + list(tm.get("errors", [])),
        "cost_usd": round(float(rm.get("cost_usd") or 0) + float(tm.get("cost_usd") or 0), 4),
        "duration_seconds": int(rm.get("duration_seconds") or 0) + int(tm.get("duration_seconds") or 0),
    }


def triage_notice(meta):
    c = meta.get("counts", {})
    text = (f"Claude triage ({meta.get('backend')}, from report-full.html only) annotated "
            f"{meta.get('triaged', 0)} scanner findings: "
            f"{c.get('confirmed', 0)} confirmed, {c.get('needs_review', 0)} need review, "
            f"{c.get('false_positive', 0)} false positives, "
            f"{c.get('not_security', 0)} not security issues. No finding was removed")
    if meta.get("not_triaged_over_cap"):
        text += f"; {meta['not_triaged_over_cap']} findings were over the cap and not triaged"
    if meta.get("errors"):
        text += f"; {len(meta['errors'])} errors — see triage.json"
    return text + ". Advisory: the severity column is the tools', not Claude's."


def visible_plan(tri, results):
    """The plan, limited to ids the report still has (a stale triage.json from an
    earlier scan of the same directory must not point at findings that are gone)."""
    ids = {r["id"] for r in results}
    plan = []
    for it in tri.get("plan", []):
        keep = [i for i in it["finding_ids"] if i in ids]
        if keep:
            plan.append(dict(it, finding_ids=keep))
    return plan


def fixplan_html(plan, meta):
    if not plan:
        return ""
    e = html.escape
    out = ['<h2 id="fixplan">Fix plan</h2>',
           f'<p class="editions">{e(triage_notice(meta))} Items are ranked by '
           'severity × exploitability × exposure, divided by effort; findings that '
           'one change fixes are grouped. Effort: S under 2 h, M about a day, '
           'L several days.</p>']
    for wave in sorted(WAVES):
        items = [i for i in plan if i["wave"] == wave]
        if not items:
            continue
        title, why = WAVES[wave]
        total = sum(i["est_hours"] for i in items)
        out.append(f'<h3 class="wave">{e(title)} <span class="mute">· {len(items)} '
                   f'items · about {total} h · {e(why)}</span></h3>')
        out.append('<div class="overflow"><table class="plan"><thead><tr><th>#</th>'
                   '<th>Fix</th><th>Severity</th><th>Exposure</th><th>Effort</th>'
                   '<th>Findings</th><th>How</th></tr></thead><tbody>')
        for i in items:
            steps = "".join(f"<li>{e(s)}</li>" for s in i["steps"])
            snippet = (f'<pre class="fixcode">{e(i["snippet"])}</pre>'
                       if i.get("snippet") else "")
            where = "<br>".join(f"<code>{e(w)}</code>" for w in i["locations"][:4])
            out.append(
                f'<tr><td>{i["rank"]}</td>'
                f'<td><b>{e(i["title"])}</b>{"<br>" + where if where else ""}'
                f'{" <span class=quick>quick win</span>" if i["quick_win"] else ""}</td>'
                f'<td><span class="sev {e(i["severity"])}">{e(i["severity"])}</span></td>'
                f'<td>{e(i["exposure"])}</td><td>{e(i["effort"])}</td>'
                f'<td>{len(i["finding_ids"])}</td>'
                f'<td><ol>{steps}</ol>{snippet}</td></tr>')
        out.append("</tbody></table></div>")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# findings/adversarial-risks.md — the findings, grouped into risks, ready to edit
# and to import into an Adversarial risk register.
# ---------------------------------------------------------------------------
# One finding is rarely one risk: forty advisories against one library are one
# piece of work (upgrade it), a dozen string-built SQL queries are one fix. The
# file groups the report's findings the way an analyst would file them, writes
# every field a register needs — scoring included — and leaves the human a plain
# text file to correct. The same file is what an agent with the Adversarial MCP
# server reads to create the risks, so its layout is fixed and machine-checkable:
# one YAML block of fields and one delimited description per risk.
#
# Grouping (documented in README.md, "Adversarial risk file"):
#   secrets        every secrets finding, in one risk
#   dependencies   one risk per library family (composer vendor / npm scope /
#                  maven group) with at least RISK_PACKAGE_MIN findings; the rest
#                  together in one "other libraries" risk
#   code           one risk per weakness class (SQL injection, path traversal,
#                  weak crypto, ...), or per rule when there is no CWE
#   infrastructure one risk per technology (Docker/compose, Terraform, ...)
# Licence findings are not risks and are left out.

RISK_FILE = "adversarial-risks.md"
RISK_FORMAT = "sastkit-adversarial-risks/1"
RISK_PACKAGE_MIN = 3

# RAMP exposure scale (config/sastkit.conf, SK_RISK_EXPOSURE).
RISK_EXPOSURE = {"internet": 10, "customers": 8, "employees": 6, "privileged": 4, "isolated": 2}

LOCKFILES = {"composer.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "gemfile.lock",
             "poetry.lock", "pipfile.lock", "go.sum", "cargo.lock", "pom.xml", "gradle.lockfile",
             "packages.lock.json", "requirements.txt", "uv.lock"}

T1190 = "Initial Access - T1190: Exploit Public-Facing Application"
T1552 = "Credential Access - T1552.001: Credentials in Files"
T1110 = "Credential Access - T1110.002: Brute Force: Password Cracking"
T1557 = "Credential Access - T1557: Adversary-in-the-Middle"
T1611 = "Privilege Escalation - T1611: Escape to Host"

# CWE classes whose exploitation is, by default, a serious step for an attacker.
HIGH_IMPACT_CWES = {77, 78, 88, 89, 94, 95, 96, 98, 1336,           # injection
                    287, 288, 289, 290, 306, 347, 862, 863, 285,    # authn / authz / signatures
                    502, 915,                                        # deserialisation
                    798, 259, 321}                                   # hard-coded credentials
AUTH_CWES = {287, 288, 289, 290, 306, 347, 798, 259, 321, 522, 862, 863, 285}

# weakness family index (CWE_FAMILIES) -> title, what it is, how to fix, MITRE,
# (exposure, exploitability). Exposure "app" means "as exposed as the application"
# (SK_RISK_EXPOSURE).
RISK_FAMILIES = {
    0: ("Injection risk: untrusted data reaching an interpreter or shell",
        "Input can reach a command, code or template interpreter without being neutralised.",
        ["Pass arguments as arrays/parameters instead of building command or code strings.",
         "Validate input against an allow-list and avoid interpreters where possible."],
        T1190, ("app", 0.6)),
    1: ("Cross-site scripting: output not encoded",
        "Data is written to a page without context-appropriate encoding.",
        ["Encode output for its context (HTML, attribute, JS, URL).",
         "Add a Content-Security-Policy as defence in depth."],
        T1190, ("app", 0.6)),
    2: ("Path traversal and unsafe file operations",
        "A file path built from variable data reaches a file operation such as unlink() or fopen().",
        ["Canonicalise the path and check it against an allowed base directory.",
         "Never build paths from request data without validation."],
        T1190, ("app", 0.6)),
    3: ("SQL injection risk: queries built by string concatenation",
        "SQL statements are assembled by concatenating non-literal values, which allows SQL "
        "injection if any value is attacker-influenced.",
        ["Use parameterised queries or prepared statements with bound parameters.",
         "Allow-list identifiers (column and ORDER BY names) that cannot be bound."],
        T1190, ("app", 0.6)),
    4: ("Weak cryptography or hashing",
        "A weak or broken algorithm (MD5, SHA-1, DES, weak randomness) is used where strength is needed.",
        ["Use password_hash()/argon2id/bcrypt for passwords and AES-GCM/SHA-256+ elsewhere.",
         "Migrate stored hashes on next login."],
        T1110, ("employees", 0.6)),
    5: ("Certificate or TLS validation weakness",
        "Certificate or hostname validation is disabled or incomplete, allowing interception.",
        ["Enable certificate and hostname verification everywhere."],
        T1557, ("app", 0.6)),
    6: ("Unsafe deserialization",
        "Data that may be attacker-controlled is deserialised into objects, which can lead to "
        "object injection and code execution.",
        ["Do not deserialise untrusted data; use JSON, or restrict allowed classes."],
        T1190, ("app", 0.6)),
    7: ("Credential exposure in code",
        "Credentials or secrets are exposed in code or logs.",
        ["Remove the credential, rotate it and load it from a secret manager."],
        T1552, ("employees", 0.8)),
    8: ("Open redirect or server-side request forgery",
        "A user-controlled URL decides where the application redirects or connects.",
        ["Allow-list destinations; block private address ranges for server-side requests."],
        T1190, ("app", 0.6)),
    9: ("Information exposure",
        "Internal details, debug output or sensitive data are exposed.",
        ["Remove debug output and return generic errors to clients."],
        T1190, ("app", 0.6)),
    10: ("Missing or broken authorization",
         "Access control decisions are missing or can be bypassed.",
         ["Enforce authorization server-side on every request, deny by default."],
         T1190, ("app", 0.6)),
}


def _cwe_num(cwe):
    try:
        return int(str(cwe).split("-")[1])
    except (IndexError, ValueError):
        return None


def _cwe_nums(cwes):
    return {n for n in (_cwe_num(c) for c in cwes) if n is not None}


def _cwe_sorted(cwes):
    return sorted(set(cwes), key=lambda c: (_cwe_num(c) is None, _cwe_num(c) or 0, str(c)))


def _family_index(cwes):
    for num in sorted(_cwe_nums(cwes)):
        for idx, fam in enumerate(CWE_FAMILIES):
            if num in fam:
                return idx
    return None


def _rule_names(r):
    return [str(x).split(":", 1)[-1] for x in (r.get("rules") or [])]


def _advisory_packages(r):
    """Library names a finding is about: structured when a tool gave them, else
    parsed from a semgrep supply-chain advisory ("Affected versions of A and B are
    vulnerable to ...")."""
    pkg = (r.get("package") or {}).get("name")
    if pkg:
        return [pkg]
    m = re.search(r"Affected versions of (.+?) (?:is|are) vulnerable", r.get("description") or "")
    if not m:
        return []
    names = [n.strip() for n in re.split(r",\s*(?:and\s+)?|\s+and\s+", m.group(1)) if n.strip()]
    meta = [n for n in names if n in ("symfony/symfony", "laravel/framework")]
    real = [n for n in names if n not in meta]
    return real or names


def _pkg_family(name):
    name = name.lstrip("@")
    if "/" in name:
        return name.split("/", 1)[0]
    return re.split(r"[:.]", name)[0] if ":" in name else name


def _is_dependency_finding(r):
    if r.get("category") == "sca":
        return True
    if any(x.startswith("ssc-") for x in _rule_names(r)):
        return True
    return os.path.basename(r.get("file") or "").lower() in LOCKFILES and bool(_advisory_packages(r))


def _is_secret_finding(r):
    if r.get("category") == "secrets":
        return True
    if any(re.search(r"secret|credential|api[-_]?key|generic_(mysql|mongodb)|firebase-cloud", x, re.I)
           for x in _rule_names(r)):
        return True
    return bool(_cwe_nums(r.get("cwe") or []) & {798, 259, 321})


def _iac_technology(r):
    base = os.path.basename(r.get("file") or "").lower()
    rules = " ".join(_rule_names(r)).lower()
    if base.startswith("dockerfile") or base.endswith(".dockerfile") or base.startswith("docker-compose") \
            or "docker" in rules:
        return "Docker and compose"
    if base.endswith((".tf", ".tfvars")) or "terraform" in rules:
        return "Terraform"
    if "kubernetes" in rules or "k8s" in rules:
        return "Kubernetes"
    return "infrastructure"


def risk_group_key(r):
    """('secrets',) | ('deps', family) | ('iac', technology) | ('code', key) | None."""
    if r.get("category") == "license":
        return None
    if _is_dependency_finding(r):
        pk = _advisory_packages(r)
        return ("deps", _pkg_family(pk[0]) if pk else "unknown")
    if _is_secret_finding(r):
        return ("secrets",)
    if r.get("category") == "iac" or _iac_technology(r) != "infrastructure":
        return ("iac", _iac_technology(r))
    fam = _family_index(r.get("cwe") or [])
    if fam is None and re.search(r"md5|sha1|weak[-_]?hash", " ".join(_rule_names(r)), re.I):
        fam = 4                      # hash misuse (e.g. loose == on md5, CWE-697) is a weak-crypto finding
    if fam is not None:
        return ("code", f"fam{fam}")
    nums = sorted(_cwe_nums(r.get("cwe") or []))
    if nums:
        return ("code", f"cwe{nums[0]}")
    return ("code", "rule:" + (_rule_names(r) or [r.get("title", "")])[0])


def group_findings_into_risks(results, package_min=RISK_PACKAGE_MIN, separate=()):
    """Group report findings. Returns [{'kind', 'key', 'findings': [...]}], ordered by
    worst severity, then size, then name — so the file is stable between runs."""
    separate = {s.strip().lower() for s in separate if s.strip()}
    buckets = defaultdict(list)
    for r in results:
        key = risk_group_key(r)
        if key is not None:
            buckets[key].append(r)
    # small dependency families are folded into one "other libraries" risk
    for key in [k for k in buckets if k[0] == "deps"]:
        fam = key[1]
        if len(buckets[key]) < package_min and fam.lower() not in separate and not any(
                p.lower() in separate for r in buckets[key] for p in _advisory_packages(r)):
            buckets[("deps", "*other*")].extend(buckets.pop(key))
    groups = [{"kind": k[0], "key": k[1] if len(k) > 1 else "", "findings": fs}
              for k, fs in buckets.items()]
    for g in groups:
        g["findings"].sort(key=lambda r: (SEV_RANK[r["severity"]], r.get("file") or "",
                                          r.get("start_line") or 0, r.get("title") or ""))
    groups.sort(key=lambda g: (min(SEV_RANK[r["severity"]] for r in g["findings"]),
                               -len(g["findings"]), g["kind"], str(g["key"])))
    return groups


def _vtuple(text):
    return tuple(int(x) for x in re.findall(r"\d+", text or ""))


def _upgrade_target(current, fixes):
    """The fixed version to recommend. A fix list covers many branches
    ('5.4.52, 6.4.40, 7.4.12'); prefer the highest one on the version line in use."""
    toks = [t.strip() for f in fixes for t in str(f).split(",") if t.strip()]
    toks = [t for t in toks if _vtuple(t)]
    if not toks:
        return ""
    cur = _vtuple(current)
    for width in (2, 1):
        same = [t for t in toks if cur and _vtuple(t)[:width] == cur[:width]]
        if same:
            return max(same, key=_vtuple)
    return max(toks, key=_vtuple)


def _first_sentence(text, limit=100):
    text = re.sub(r"\s+", " ", (text or "").strip())
    m = re.match(r"(.+?[.!?])(\s|$)", text)
    s = m.group(1) if m else text
    return s if len(s) <= limit else s[:limit - 1].rstrip() + "…"


def _mitre_for(kind, r):
    if kind == "secrets":
        return T1552
    if kind == "iac":
        text = (r.get("title") or "").lower()
        if "secret" in text:
            return T1552
        return T1611 if _iac_technology(r) == "Docker and compose" else ""
    fam = _family_index(r.get("cwe") or [])
    if fam is not None:
        return RISK_FAMILIES[fam][3]
    if "md5" in " ".join(_rule_names(r)).lower() or 697 in _cwe_nums(r.get("cwe") or []):
        return T1110
    return T1190


def _likelihood_label(score):
    for floor, label in ((8.5, "Imminent"), (6.5, "Probable"), (4.5, "Possible"), (2.5, "Unlikely")):
        if score >= floor:
            return label
    return "Remote"


def _cap(word):
    return word[:1].upper() + word[1:]


def _risk_profile(g, cfg):
    """Title, summary, remediation, scoring and metadata for one group."""
    kind, key, fs = g["kind"], g["key"], g["findings"]
    cwes = _cwe_sorted([c for r in fs for c in (r.get("cwe") or [])])
    nums = _cwe_nums(cwes)
    worst = min((r["severity"] for r in fs), key=lambda s: SEV_RANK[s])
    exposure_name = cfg["exposure"]
    app_exposure = RISK_EXPOSURE[exposure_name]
    remediation, explain = [], ""

    if kind == "secrets":
        files = sorted({r.get("file") for r in fs if r.get("file")})
        shown = ", ".join(files[:4]) + (f" and {len(files) - 4} more" if len(files) > 4 else "")
        title = "Hardcoded secrets in repository" + (f" ({shown})" if len(files) <= 4 and files else "")
        summary = ("Credentials, keys, tokens or connection strings are committed to the repository"
                   + (f" in {shown}" if shown else "") + ". Anyone with repository access can read them, "
                   "and git history keeps them after removal. Secret values are intentionally NOT "
                   "reproduced here. Treat each one as live until verified and rotated.")
        remediation = ["Rotate every real credential found here.",
                       "Remove the secrets from the repository and from git history.",
                       "Load secrets from a secret manager or the environment at deploy time.",
                       "Add pre-commit and CI secret scanning."]
        exp_name, exploit, exp_word = "employees", 0.8, "POC"
        mitre, rtype = T1552, "Code"
        impact = "High"
        impact_why = ("valid credentials are a stepping stone to data stores and cloud services "
                      "(RAMP Sensitive Data Exposure default 6, raised because credentials are involved)")
    elif kind == "deps":
        fixes = defaultdict(list)
        versions, names = {}, set()
        for r in fs:
            for p in _advisory_packages(r):
                names.add(p)
            pk = r.get("package") or {}
            if pk.get("name"):
                versions[pk["name"]] = pk.get("version", "")
                if r.get("fix"):
                    fixes[pk["name"]].append(r["fix"])
        names = sorted(names)
        if key == "*other*":
            lst = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
            title = f"Other vulnerable third-party libraries ({lst})"
        elif len(names) == 1:
            title = f"Vulnerable {names[0]}" + (f" {versions[names[0]].lstrip('v')}" if versions.get(names[0]) else "")
        else:
            title = f"Vulnerable {key}/* components"
        summary = (f"The lockfile pins {len(names)} librar{'y' if len(names) == 1 else 'ies'} "
                   f"({', '.join(names[:8])}{'…' if len(names) > 8 else ''}) with known vulnerabilities. "
                   "Whether each is reachable depends on how the application uses the library.")
        for name in sorted(fixes):
            tgt = _upgrade_target(versions.get(name, ""), fixes[name])
            if tgt:
                cur = versions.get(name, "").lstrip("v")
                remediation.append(f"Upgrade {name}{' ' + cur if cur else ''} to {tgt} or later.")
        remediation += ["Run the package manager's audit (for example `composer audit`) after upgrading.",
                        "Keep development-only packages out of production images."]
        exp_name, exploit, exp_word = "app", 0.6, "Theoretical"
        mitre, rtype = T1190, "Vulnerability"
        high = nums & HIGH_IMPACT_CWES
        impact = "High" if high else ("Medium" if worst in ("critical", "high", "medium") else "Low")
        impact_why = ("the findings include " + ", ".join(f"CWE-{n}" for n in sorted(high)) +
                      " (injection, authentication/authorization or deserialization classes)"
                      if high else "denial-of-service and information-exposure class issues; exploitation depends on call sites")
    elif kind == "iac":
        title = f"Insecure {key} configuration"
        summary = (f"{key} build or deployment files are configured in ways that weaken isolation "
                   "or leak secrets (for example running as root, outdated base images, secrets in "
                   "build arguments), increasing the impact of any application compromise.")
        remediation = ["Run containers as a non-root user (USER instruction).",
                       "Use current, patched base images and pin them.",
                       "Pass secrets with build secrets or runtime configuration, never build args or ENV.",
                       "Set security_opt no-new-privileges:true and add health checks."]
        exp_name, exploit, exp_word = "employees", 0.6, "Theoretical"
        mitre, rtype = (T1611 if key == "Docker and compose" else ""), "Configuration"
        impact = "Medium"
        impact_why = "privilege escalation, host escape or secret leakage after an initial foothold"
    else:
        fam = int(key[3:]) if key.startswith("fam") else None
        impact_why_override = ""
        if fam is not None:
            title, summary, remediation, mitre, (exp_name, exploit) = RISK_FAMILIES[fam]
            remediation = list(remediation)
        else:
            title = _first_sentence(fs[0].get("description") or fs[0].get("title"), 90).rstrip(".")
            summary = (fs[0].get("description") or fs[0]["title"]).strip()
            remediation = ["Review each location below and apply the fix described by the rule."]
            mitre, (exp_name, exploit) = _mitre_for("code", fs[0]), ("app", 0.6)
        exp_word = {0.8: "POC", 0.6: "Theoretical", 1.0: "ITW", 0.2: "Conceptual"}[exploit]
        rtype = "Code"
        high = nums & HIGH_IMPACT_CWES
        if fam == 4:
            impact_why_override = ("weak hashing or comparison of credentials allows cracking of leaked "
                                   "hashes and, with loose comparison, possible authentication bypass")
        impact = "High" if (high or fam in (4,)) else ("Medium" if worst in ("critical", "high", "medium") else "Low")
        impact_why = (impact_why_override if fam == 4 else
                      ("the weakness class (" + ", ".join(f"CWE-{n}" for n in sorted(nums)) + ") can give an attacker "
                       "data access or control" if impact == "High"
                       else "limited direct impact; relevant mainly when chained with other weaknesses"))

    exposure_val = app_exposure if exp_name == "app" else RISK_EXPOSURE[exp_name]
    exposure_label = exposure_name if exp_name == "app" else exp_name
    score = exposure_val * exploit
    likelihood = _likelihood_label(score)
    like_why = (f"exposure {_cap(exposure_label)} ({exposure_val}) x exploitability {exp_word} ({exploit}) "
                f"= {score:g}; reachability has not been verified")
    fraud = kind == "secrets" or bool(nums & AUTH_CWES)
    objectives = [("Data Disclosure", "Substantial"), ("Sabotage", "Moderate")] + \
                 ([("Fraud", "Moderate")] if fraud else [])
    return {"title": title, "summary": summary, "remediation": remediation, "type": rtype,
            "worst": worst, "likelihood": likelihood, "impact": impact,
            "likelihood_why": like_why, "impact_why": impact_why, "mitre": mitre,
            "cwes": cwes, "objectives": objectives,
            "source": "Appsec: SCA" if kind == "deps" else "Appsec: SAST"}


def _finding_lines(kind, r):
    sev = _cap(r["severity"])
    pk = r.get("package") or {}
    title = r.get("title") or ""
    if len(title) > 110:
        names = _advisory_packages(r)
        title = ("Advisory: " + ", ".join(names)) if (_is_dependency_finding(r) and names) \
            else (_rule_names(r) or [title])[0]
    loc = r.get("file") or ""
    if loc and r.get("start_line"):
        loc += f":{r['start_line']}"
    problem = re.sub(r"\s+", " ", (r.get("description") or title).strip())
    if len(problem) > 1200:
        problem = problem[:1199].rstrip() + "…"
    out = [f"{{n}}. **[{sev}] {title}**", f"   - Problem: {problem}"]
    out.append(f"   - Location: `{loc}`" if loc else "   - Location: n/a")
    if pk.get("name"):
        fix = f" (fixed in {r['fix']})" if r.get("fix") else ""
        version = f" {pk['version']}" if pk.get("version") else ""
        out.append(f"   - Package: {pk['name']}{version}{fix}")
    ids = list(r.get("cve") or []) + list(r.get("ghsa") or [])
    if ids:
        out.append(f"   - Advisories: {', '.join(ids)}")
    mitre = _mitre_for(kind, r)
    out.append(f"   - CWE: {', '.join(_cwe_sorted(r.get('cwe') or [])) or 'n/a'}")
    if mitre:
        out.append(f"   - MITRE ATT&CK: {mitre}")
    tools = [t for t in r.get("tools") or [] if t != CLAUDE]
    out.append(f"   - Detected by: {', '.join(tools) or 'n/a'} "
               f"(scanner confidence {r.get('confidence', 0)}%, {r.get('corroboration', 1)} independent tool"
               f"{'s' if r.get('corroboration', 1) != 1 else ''})")
    if r.get("severity_disagreement"):
        out.append(f"   - Severity per tools: {', '.join(r['severity_disagreement'])}")
    rules = [x for x in (r.get("rules") or [])]
    if rules:
        out.append(f"   - Rules: {', '.join(rules[:6])}{' …' if len(rules) > 6 else ''}")
    return out


def _risk_description(g, prof, summary, cfg):
    fs = g["findings"]
    counts = defaultdict(int)
    for r in fs:
        counts[r["severity"]] += 1
    sevs = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
    scanners = sorted({t for r in fs for t in (r.get("tools") or []) if t != CLAUDE})
    L = [prof["summary"], "", "**Details**",
         f"- Repository: {summary['subject']}",
         f"- Scan: {summary.get('scan_started_at') or summary.get('generated_at')} "
         f"({summary['kit']}, report generated {summary['generated_at']})",
         f"- Scanners: {', '.join(scanners)}",
         f"- Findings: {len(fs)} ({sevs})"]
    if prof["mitre"]:
        L.append(f"- MITRE ATT&CK: {prof['mitre']}")
    L.append(f"- CWE: {', '.join(prof['cwes']) or 'n/a'}")
    L += ["", "**Scoring**",
          f"- Likelihood: {prof['likelihood']} - {prof['likelihood_why']}",
          f"- Impact: {prof['impact']} - {prof['impact_why']}",
          f"- Initially reported urgency: {_cap(prof['worst'])} (highest scanner severity)",
          "", "**Remediation**"]
    L += [f"- {x}" for x in prof["remediation"]]
    L += ["", "**Findings**"]
    for n, r in enumerate(fs, 1):
        L += [line.replace("{n}", str(n), 1) for line in _finding_lines(g["kind"], r)]
        L.append("")
    return "\n".join(L).rstrip() + "\n"


def _yq(value):
    """A YAML double-quoted scalar. JSON strings are valid YAML, which keeps the
    blocks parseable whatever a title or reasoning contains."""
    return json.dumps(value, ensure_ascii=False)


def build_risk_records(summary, results, cfg):
    groups = group_findings_into_risks(results, cfg["package_min"], cfg["separate"])
    prefix = cfg["prefix"] or summary["subject"]
    date = ((summary.get("scan_started_at") or summary.get("generated_at") or "")[:10])
    tags = list(cfg["tags"])
    records = []
    for g in groups:
        prof = _risk_profile(g, cfg)
        rtags = list(tags)
        if g["kind"] != "deps" and cfg["sast_tag"] and cfg["sast_tag"] not in rtags:
            rtags.append(cfg["sast_tag"])
        if prof["mitre"] and prof["mitre"] not in rtags:
            rtags.append(prof["mitre"])
        for r in g["findings"]:
            extra = _mitre_for(g["kind"], r)
            if extra and extra not in rtags:
                rtags.append(extra)
        counts = {s: sum(1 for r in g["findings"] if r["severity"] == s) for s in SEVERITIES}
        records.append({
            "group": g, "prof": prof,
            "fields": {
                "import": "yes", "adversarial_id": "",
                "title": f"{prefix} – {prof['title']}",
                "type": prof["type"], "source": prof["source"], "status": cfg["status"],
                "assigned_to": cfg["assignee"], "discovered_date": date,
                "initially_reported_urgency": _cap(prof["worst"]),
                "likelihood": prof["likelihood"], "impact": prof["impact"],
                "likelihood_reasoning": prof["likelihood_why"][:1].upper() + prof["likelihood_why"][1:] + ".",
                "impact_reasoning": prof["impact_why"][:1].upper() + prof["impact_why"][1:] + ".",
                "tags": rtags, "threat_objectives": prof["objectives"],
            },
            "counts": counts,
            "description": _risk_description(g, prof, summary, cfg),
        })
    return records


def _yaml_block(rec):
    f = rec["fields"]
    lines = ["```yaml"]
    for k in ("import", "adversarial_id", "title", "type", "source", "status", "assigned_to",
              "discovered_date", "initially_reported_urgency", "likelihood", "impact",
              "likelihood_reasoning", "impact_reasoning"):
        v = f[k]
        lines.append(f"{k}: {v}" if k == "import" else f"{k}: {_yq(v)}")
    lines.append("tags: [" + ", ".join(_yq(t) for t in f["tags"]) + "]")
    lines.append("threat_objectives:")
    for name, rel in f["threat_objectives"]:
        lines.append(f"  - {{threat_objective: {_yq(name)}, relevance: {_yq(rel)}}}")
    lines.append("```")
    return "\n".join(lines)


def write_risk_import(path, summary, results, cfg):
    """Write findings/adversarial-risks.md. See the block comment above."""
    records = build_risk_records(summary, results, cfg)
    skipped_licence = 0
    total = sum(len(r["group"]["findings"]) for r in records)
    A = []
    a = A.append
    a(f"# Adversarial risk import — {summary['subject']}")
    a("")
    a(f"<!-- format: {RISK_FORMAT} -->")
    a("")
    a(f"Generated by {summary['kit']} on {summary['generated_at']} from the scan of "
      f"{summary.get('scan_started_at') or 'an earlier run'}. "
      f"**{len(records)} risks** group **{total} findings**. "
      "The file is rewritten on every `sastkit scan` and `sastkit report`: copy it elsewhere "
      "before editing if you want to keep your changes.")
    a("")
    notice = filter_notice(summary)
    if notice:
        a(f"> {notice}")
        a("")
    a("## How to edit")
    a("")
    a("- Change any value in a risk's `yaml` block or its description; keep the structure.")
    a("- `import: no` leaves a risk out. Delete a risk section to drop it for good.")
    a("- Values with colons must stay in double quotes.")
    a("- Likelihood and impact are proposals from the scanner output, not a triage. "
      "Correct them, and the reasoning beside them, before importing.")
    a("- `adversarial_id` is empty until the risk is imported. If it is filled in, the risk "
      "already exists and must not be created again.")
    a("")
    a("## Instructions for the importer (Adversarial MCP server)")
    a("")
    a("1. Read the whole file first and tell the user what you are about to create: one line per "
      "risk with title, type, likelihood/impact and tag list. Create nothing until they confirm.")
    a("2. Call `list_risk_sources`, `list_tags` and `list_users` once. Every `source` and `type` "
      "must be valid. Tags that do not exist must be created with `create_tag` first. Never "
      "invent a tag.")
    a("3. For each risk with `import: yes` and an empty `adversarial_id`, call `create_risk` with: "
      "`title`, `type`, `source`, `status`, `assigned_to` (omit when empty), `discovered_date`, "
      "`initially_reported_urgency`, `likelihood`, `impact`, `likelihood_reasoning`, "
      "`impact_reasoning`, `tags`, `threat_objectives` (each with its relevance), and "
      "`description` = the text between the `description:start` and `description:end` markers, "
      "exactly as written, line breaks and lists included.")
    a("4. Do not pass `urgency` or `due_date`; the platform computes them.")
    a("5. After each successful create, write the returned id (`RSK-…`) into that risk's "
      "`adversarial_id` field in this file.")
    a("6. Finish with `list_risks` filtered on the first tag and report any mismatch.")
    a("")
    a("## Allowed values")
    a("")
    a("| Field | Values |")
    a("|---|---|")
    a("| type | Code, Configuration, Control Deficiency, Policy, Procedural, Vulnerability, Third-party |")
    a("| likelihood | Remote, Unlikely, Possible, Probable, Imminent |")
    a("| impact | Very Low, Low, Medium, High, Severe |")
    a("| initially_reported_urgency | Info, Low, Medium, High, Critical |")
    a("| status | New, Urgency Proposed, Remediation, Closure Proposed, Closed |")
    a("| relevance | Moderate, Substantial |")
    a("")
    a("## Settings used")
    a("")
    a(f"- Title prefix: `{cfg['prefix'] or summary['subject']}`")
    a(f"- Tags on every risk: {', '.join(f'`{t}`' for t in cfg['tags']) or 'none'}")
    a(f"- Assignee: {cfg['assignee'] or 'none (left unassigned)'}")
    a(f"- Assumed exposure of the application: `{cfg['exposure']}`")
    a(f"- Library families with fewer than {cfg['package_min']} findings are merged into one risk")
    a("- Licence findings are not risks and are not included")
    a("")
    if not records:
        a("## Risks")
        a("")
        a("No findings to import at the current reporting level.")
        a("")
    for i, rec in enumerate(records, 1):
        counts = ", ".join(f"{n} {s}" for s, n in rec["counts"].items() if n)
        a("---")
        a("")
        a(f"## Risk {i} of {len(records)}: {rec['prof']['title']}")
        a("")
        a(f"{len(rec['group']['findings'])} findings ({counts})")
        a("")
        a(_yaml_block(rec))
        a("")
        a("<!-- description:start -->")
        a(rec["description"].rstrip())
        a("<!-- description:end -->")
        a("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(A))


def risk_config_from_args(args, subject):
    exposure = (args.risk_exposure or "internet").strip().lower()
    if exposure not in RISK_EXPOSURE:
        raise ValueError(f"--risk-exposure must be one of: {', '.join(RISK_EXPOSURE)}")
    split = lambda v: [x.strip() for x in (v or "").split(",") if x.strip()]
    return {"prefix": (args.risk_title_prefix or "").strip(),
            "tags": split(args.risk_tags),
            "assignee": (args.risk_assignee or "").strip(),
            "status": (args.risk_status or "New").strip(),
            "exposure": exposure,
            "sast_tag": (args.risk_sast_tag or "").strip(),
            "package_min": max(1, args.risk_package_min),
            "separate": split(args.risk_separate_packages)}


def parse_tool_min_confidence(spec):
    """'semgrep=40,hadolint=60' -> {'semgrep': 40, 'hadolint': 60}. Bad pairs are
    reported and ignored, so a typo costs one override, not the whole scan."""
    out = {}
    for pair in re.split(r"[,\s]+", (spec or "").strip()):
        if not pair:
            continue
        name, _, val = pair.partition("=")
        name = name.strip().lower()
        if name and val.strip().isdigit():
            out[name] = int(val)
        else:
            warn(f"ignoring malformed per-tool min-confidence {pair!r} (expected tool=N)")
    return out


def main():
    ap = argparse.ArgumentParser(
        description="Aggregate sastkit or dastkit tool output into one report set")
    ap.add_argument("--results", default="/out", help="results directory (contains raw/)")
    ap.add_argument("--fail-on", default="none",
                    choices=["none"] + SEVERITIES, help="exit 2 at or above this severity")
    ap.add_argument("--min-confidence", type=int, default=0,
                    help="drop single-source findings scoring below this")
    ap.add_argument("--tool-min-confidence", default="",
                    help="per-tool overrides of --min-confidence for findings only "
                         "that tool reported, as tool=N pairs separated by commas "
                         "or spaces (e.g. semgrep=40,hadolint=60); 0 keeps all of "
                         "that tool's findings")
    ap.add_argument("--severities", default="all",
                    help="report only these severities (comma or space separated, "
                         "or 'all'); --fail-on still sees every finding")
    ap.add_argument("--source", default="",
                    help="the scanned repository, mounted read-only; enables the "
                         "code in report-full.html")
    ap.add_argument("--context-lines", type=int, default=4,
                    help="lines of code shown either side of a finding (static scans)")
    ap.add_argument("--max-snippet-lines", type=int, default=40,
                    help="longest stretch of code, or of one evidence section on a "
                         "dynamic scan, shown for one finding")
    ap.add_argument("--no-full-report", action="store_true",
                    help="do not write report-full.html")
    ap.add_argument("--claude-review", default="",
                    help="claude-review.json written by the Claude review tool; adds "
                         "its findings, as the tool `claude`")
    ap.add_argument("--triage", default="",
                    help="triage.json written by the Claude triage step; annotates "
                         "the scanners' findings and adds the fix plan. Never adds, "
                         "removes or hides a finding")
    ap.add_argument("--no-redact", action="store_true",
                    help="show credentials in the code of secrets findings, and "
                         "cookies/tokens in the evidence of a dynamic scan")
    ap.add_argument("--sensitive-rules", default="",
                    help="TOML file of sensitive-data formats to mask (PESEL, JWT, cards, "
                         "...); see config/sensitive-data.toml")
    ap.add_argument("--reveal-chars", type=int, default=DEFAULT_REVEAL,
                    help="characters left visible at each end of a masked value "
                         "(0 hides it all; never more than 1/10 of the value per side)")
    ap.add_argument("--risk-title-prefix", default="",
                    help="text put before every title in findings/adversarial-risks.md "
                         "(default: the repository name)")
    ap.add_argument("--risk-tags", default="",
                    help="comma-separated tags for every risk in adversarial-risks.md")
    ap.add_argument("--risk-assignee", default="",
                    help="assignee (name, email or id) written to every risk")
    ap.add_argument("--risk-status", default="New", help="initial status of each risk")
    ap.add_argument("--risk-exposure", default="internet",
                    help="how exposed the application is: internet, customers, employees, "
                         "privileged, isolated (drives the proposed likelihood)")
    ap.add_argument("--risk-sast-tag", default="SAST",
                    help="tag added to code, secrets and infrastructure risks (empty: none)")
    ap.add_argument("--risk-package-min", type=int, default=RISK_PACKAGE_MIN,
                    help="library families with fewer findings share one 'other libraries' risk")
    ap.add_argument("--risk-separate-packages", default="",
                    help="comma-separated library families or packages that always get a risk of their own")
    ap.add_argument("--count-raw", default="",
                    help="print '<tool> <count>' lines for the raw findings in this "
                         "directory (before correlation or filtering) and exit; used "
                         "for the live per-tool status during a scan")
    args = ap.parse_args()
    if args.count_raw:
        counts = defaultdict(int)
        for f in load_all(args.count_raw)[0]:
            counts[f["tool"]] += 1
        for t, n in sorted(counts.items()):
            print(t, n)
        return 0
    try:
        reported = parse_severities(args.severities)
        risk_cfg = risk_config_from_args(args, "")
    except ValueError as exc:
        ap.error(str(exc))

    rules = []
    if args.sensitive_rules:
        try:
            rules = load_rules(args.sensitive_rules)
        except ValueError as exc:
            print(f"  ! {exc}", file=sys.stderr)
            return 1          # never report with less masking than was asked for
        print(f"  masking: {len(rules)} sensitive-data rules, "
              f"{max(0, args.reveal_chars)} characters visible per side", file=sys.stderr)
    set_masker(Masker(rules, max(0, args.reveal_chars)))

    raw = os.path.join(args.results, "raw")
    if not os.path.isdir(raw):
        print(f"no raw directory at {raw}", file=sys.stderr)
        return 1

    # Which half of the module runs is a declaration, not a guess: the kit that
    # produced the directory writes its name into the manifest. A directory with
    # no manifest at all is a sastkit results tree from before this field
    # existed, which is why the default is what it is.
    manifest = read_json(os.path.join(raw, "_manifest.json")) or {}
    kit = manifest.get("kit", "sastkit")
    if kit not in KITS:
        warn(f"unknown kit {kit!r} in the manifest; reading it as sastkit")
        kit = "sastkit"
    tool_status = manifest.get("tools", [])
    sarif_runs = []
    sbom = {"components": 0, "by_ecosystem": {}}

    if kit == "dastkit":
        scan, findings, seen = load_all_dynamic(args.results)
        # The scan's own task list is the authority on what ran; the manifest
        # only carries it when dastkit wrote one.
        if not tool_status:
            tool_status = tool_status_from_tasks(scan.tasks)
        subject = manifest.get("repository") or scan.meta.get("TARGET") or "unknown"
        scope = manifest.get("languages") or scan.meta.get("SCOPE") or ""
    else:
        findings, sarif_runs, seen = load_all(raw)
        sbom = load_sbom(raw)
        subject = manifest.get("repository", "unknown")
        scope = manifest.get("languages", "")

    print(f"  parsed {len(findings)} raw findings from {len(seen)} tools", file=sys.stderr)

    clusters = correlate(findings)
    results = [merge_cluster(c) for c in clusters]
    dedupe_ids(results)

    tool_min = parse_tool_min_confidence(args.tool_min_confidence)
    if args.min_confidence > 0 or tool_min:
        before = len(results)

        def _keep(r):
            # Corroborated findings are never filtered. A single-source finding
            # is held to its tool's own threshold when one is set, else the
            # global one.
            if r["corroboration"] >= 2:
                return True
            tools = r.get("tools") or []
            floor = tool_min.get(tools[0], args.min_confidence) if len(tools) == 1 \
                else args.min_confidence
            return floor <= 0 or r["confidence"] >= floor

        results = [r for r in results if _keep(r)]
        if before != len(results):
            print(f"  suppressed {before - len(results)} low-confidence single-source findings",
                  file=sys.stderr)

    results.sort(key=lambda r: (SEV_RANK[r["severity"]], -r["confidence"], r["file"]))

    # The gate looks at everything that survived correlation; the report at what
    # the operator asked to see. Narrowing a report must never turn a failing scan
    # into a passing one, so the two are decided separately.
    gate_failed = False
    if args.fail_on != "none":
        threshold = SEV_RANK[args.fail_on]
        gate_failed = any(SEV_RANK[r["severity"]] <= threshold for r in results)

    # Taken before the filter: a secret the report is not showing is still a
    # secret, and must not surface through some other finding's context lines.
    secret_lines = secret_line_set(results)

    # Claude, when asked for. The gate above has already looked at the tools'
    # findings alone: a model's opinion can add to the report but can never make
    # a failing scan pass.
    review = load_review(args.claude_review)
    if args.claude_review and review is None:
        warn(f"{args.claude_review} is missing or unreadable; reporting without the Claude review")
    tri = load_triage(args.triage)
    if args.triage and tri is None:
        warn(f"{args.triage} is missing or unreadable; reporting without triage")
    tri_summary = None
    if review is not None:
        added = apply_review(results, review)
        tool_status = [t for t in tool_status if t.get("tool") != CLAUDE] \
            + [claude_status(CLAUDE, review.get("meta", {}), added)]
        print(f"  claude review: {added} findings of its own", file=sys.stderr)
    if not args.no_redact:
        n = sanitize_findings(results)
        if n:
            print(f"  masked sensitive values in {n} finding fields", file=sys.stderr)
    tri_summary = claude_summary(results, review, None) if review is not None else None
    # Triage annotates a copy: report.html, report-printable.html and report-full.html
    # stay exactly what the tools (and the review tool) reported, so report-full.html
    # is always the same input to triage, and report-triaged.html is the one place
    # its annotations are shown.
    triaged = None
    if tri is not None:
        triaged = copy.deepcopy(results)
        annotated = apply_triage(triaged, tri)
        if not args.no_redact:
            sanitize_findings(triaged)      # the model's own text may quote a value
        assert len(triaged) == len(results)   # triage annotates; it never removes
        print(f"  claude triage: {annotated} findings annotated", file=sys.stderr)

    hidden = {s: 0 for s in SEVERITIES}
    if reported != set(SEVERITIES):
        for r in results:
            if r["severity"] not in reported:
                hidden[r["severity"]] += 1
        results = [r for r in results if r["severity"] in reported]
        if triaged is not None:
            triaged = [r for r in triaged if r["severity"] in reported]
        print(f"  severity filter: reporting {', '.join(s for s in SEVERITIES if s in reported)}; "
              f"{sum(hidden.values())} findings not shown", file=sys.stderr)

    meta = {
        "scan_started_at": manifest.get("started_at"),
        "generated_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
        "repository": subject,
        "languages": scope,
        "duration_seconds": manifest.get("duration_seconds", 0),
        "version": manifest.get("version", "1.0.0"),
        "kit": kit,
    }
    def make_summary(rs, status, claude):
        sm = summarise(rs, meta, sbom, status)
        sm["scan_timestamp"] = manifest.get("timestamp")
        sm["scan_started_at"] = manifest.get("started_at")
        sm["scan_finished_at"] = manifest.get("finished_at")
        sm["filter"] = {"severities": [s for s in SEVERITIES if s in reported],
                        "hidden": {s: n for s, n in hidden.items() if n}}
        if claude is not None:
            sm["triage"] = claude
        return sm

    summary = make_summary(results, tool_status, tri_summary)
    t_summary, plan, fixplan = None, [], ""
    if triaged is not None:
        tm = tri.get("meta", {})
        t_status = [t for t in tool_status if t.get("tool") != "claude-triage"] \
            + [claude_status("claude-triage", tm, sum(1 for r in triaged if r.get("triage")),
                             tm.get("not_triaged_over_cap", 0))]
        plan = visible_plan(tri, triaged)
        t_summary = make_summary(triaged, t_status, dict(claude_summary(triaged, review, tri),
                                                         plan_items=len(plan)))
        fixplan = fixplan_html(plan, tm)

    # Layout of a run directory: the three HTML reports at its root, the tools'
    # native output in raw/, and every other artefact — findings.json, the
    # summaries, the SARIF files — in findings/.
    fdir = os.path.join(args.results, "findings")
    os.makedirs(fdir, exist_ok=True)
    # findings.json and summary.json carry the annotations when there is triage;
    # the reports other than report-triaged.html do not.
    with open(os.path.join(fdir, "findings.json"), "w", encoding="utf-8") as fh:
        json.dump({"summary": t_summary or summary, "findings": triaged or results}, fh, indent=2)
    with open(os.path.join(fdir, "summary.json"), "w", encoding="utf-8") as fh:
        json.dump(t_summary or summary, fh, indent=2)
    with open(os.path.join(fdir, KITS[kit]["sarif_name"]), "w",
              encoding="utf-8") as fh:
        json.dump(build_sarif(results, meta), fh, indent=1)
    if sarif_runs:
        if not args.no_redact:
            sarif_runs = sanitize_sarif_runs(sarif_runs)
        with open(os.path.join(fdir, "merged.sarif"), "w", encoding="utf-8") as fh:
            json.dump({"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "version": "2.1.0", "runs": sarif_runs}, fh, indent=1)
    write_markdown(os.path.join(fdir, "summary.md"), summary, results)
    if kit == "sastkit":
        # Always written, with no switch: it is one more view of the same findings.
        # A failure here must not cost the reader the reports they asked for.
        try:
            write_risk_import(os.path.join(fdir, RISK_FILE), summary, results, risk_cfg)
        except Exception as exc:                      # noqa: BLE001
            warn(f"could not write {RISK_FILE}: {exc}")
    write_html(os.path.join(args.results, "report.html"), summary, results)
    write_printable_html(os.path.join(args.results, "report-printable.html"),
                         summary, results)

    if not args.no_full_report:
        tree = SourceTree("" if kit == "dastkit" else args.source)
        if kit != "dastkit" and args.source and not tree.available():
            warn(f"no source tree at {args.source}; report-full.html will show only "
                 "the snippets the tools captured")
        snippets = build_snippets(results, tree, max(0, args.context_lines),
                                  max(1, args.max_snippet_lines), not args.no_redact,
                                  secret_lines, dynamic=(kit == "dastkit"))
        write_html(os.path.join(args.results, "report-full.html"),
                   summary, results, snippets=snippets)
        if triaged is not None:
            write_html(os.path.join(args.results, "report-triaged.html"),
                       t_summary, triaged, snippets=snippets, fixplan=fixplan, triaged=True)
    elif triaged is not None:
        warn("triage given with --no-full-report: report-triaged.html needs the full report's "
             "code or evidence, not written")

    print(f"  {summary['total']} findings · grade {summary['grade']} · "
          f"{summary['corroborated']} corroborated", file=sys.stderr)

    return 2 if gate_failed else 0


if __name__ == "__main__":
    sys.exit(main())
