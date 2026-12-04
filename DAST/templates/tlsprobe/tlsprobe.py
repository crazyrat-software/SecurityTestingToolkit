#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""tlsprobe - TLS and post-quantum (PQC) readiness probe for dastkit.

One endpoint per run. It drives the container's own OpenSSL 3.5 `s_client`
and records what the server actually *negotiates*, so every fact in the output
is an observation and not an inference:

  * which key-exchange groups the server accepts in TLS 1.3, split into
    hybrid post-quantum (X25519MLKEM768, ...), pure ML-KEM and classical;
  * which group a stock OpenSSL 3.5 client ends up with when it offers
    everything (what real traffic gets);
  * which protocol versions (TLS 1.0 - 1.3) it will still speak;
  * the leaf certificate: key type/size, signature algorithm, validity and
    whether the key is post-quantum (ML-DSA / SLH-DSA).

Usage:
  tlsprobe.py --host HOST --port PORT [--starttls smtp|imap|pop3] \
      [--timeout 10] [--output FILE]

Output: a single JSON document on stdout (and to --output when given).
Never opens more than one connection at a time and sends no application data.
"""
import argparse
import json
import re
import subprocess
import sys

# Names are the ones OpenSSL's `list -tls-groups` prints; the probe fails the
# image build rather than run with a build that lacks the ML-KEM ones.
HYBRID_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
PURE_GROUPS = ["MLKEM768", "MLKEM1024", "MLKEM512"]
CLASSICAL_GROUPS = ["X25519", "secp256r1", "secp384r1"]

# s_client's -tlsX flag, and the name it reports the version under.
PROTOCOLS = [("TLSv1.0", "-tls1"), ("TLSv1.1", "-tls1_1"),
             ("TLSv1.2", "-tls1_2"), ("TLSv1.3", "-tls1_3")]

PQ_KEY = re.compile(r"ML-?DSA|SLH-?DSA|DILITHIUM|FALCON|SPHINCS|ML-?KEM", re.I)

# Not a typo: the legacy versions are refused by OpenSSL's default security
# level, and a probe that cannot even try them would report "not supported"
# for a server that very much supports them.
LEGACY_CIPHERS = "ALL:@SECLEVEL=0"


def openssl_version():
    try:
        out = subprocess.run(["openssl", "version"], capture_output=True,
                             text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""
    return out


def s_client(host, port, starttls, timeout, extra):
    """One handshake. Returns (parsed facts or None, raw stdout+stderr)."""
    cmd = ["openssl", "s_client", "-connect", "%s:%s" % (host, port),
           "-servername", host]
    if starttls:
        cmd += ["-starttls", starttls]
    cmd += extra
    try:
        proc = subprocess.run(cmd, input=b"", capture_output=True,
                              timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except OSError as exc:
        return None, str(exc)
    text = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", "replace")
    return parse_session(text), text


# What OpenSSL calls a classical curve in a "Temp Key" line, to the TLS name.
GROUP_ALIASES = {"prime256v1": "secp256r1", "p-256": "secp256r1",
                 "p-384": "secp384r1", "p-521": "secp521r1"}


def group_name(temp_key):
    """'X25519, 253 bits' or 'ECDH, prime256v1, 256 bits' -> the group name."""
    parts = [x.strip() for x in temp_key.split(",")]
    name = parts[1] if parts[0].upper() == "ECDH" and len(parts) > 1 else parts[0]
    return GROUP_ALIASES.get(name.lower(), name)


def parse_session(text):
    """The facts of a completed handshake, or None when none completed."""
    # "Cipher is (NONE)" is what s_client prints when the server answered with
    # an alert; "Protocol: TLSv1.3" alone is the version it *tried*.
    cipher = re.search(r"^New, \S+, Cipher is (\S+)", text, re.M)
    if not cipher or cipher.group(1).strip("()") == "NONE":
        return None
    proto = re.search(r"^\s*Protocol\s*:\s*(\S+)", text, re.M)
    group = re.search(r"^Negotiated TLS1\.3 group:\s*(\S+)", text, re.M)
    # TLS 1.3 prints the group on its own line for the ML-KEM family and as the
    # temp key for the classical ones; TLS 1.2 only ever has the latter.
    temp = re.search(r"^(?:Peer|Server) Temp Key:\s*(.+)$", text, re.M)
    sig = re.search(r"^Peer signature type:\s*(\S+)", text, re.M)
    name = proto.group(1) if proto else ""
    if name == "TLSv1":
        name = "TLSv1.0"
    temp_key = temp.group(1).strip() if temp else ""
    chosen = group.group(1) if group and group.group(1) != "<NULL>" else None
    if chosen is None and temp_key:
        chosen = group_name(temp_key)
    facts = {"protocol": name, "cipher": cipher.group(1),
             "group": chosen, "temp_key": temp_key,
             "signature": sig.group(1) if sig else ""}
    return facts


def parse_certificate(text):
    """Leaf certificate facts from the 'Certificate chain' block s_client prints."""
    cert = {}
    subject = re.search(r"^ 0 s:(.*)$", text, re.M)
    issuer = re.search(r"^\s+i:(.*)$", text, re.M)
    # "a:PKEY: RSA, 2048 (bit); sigalg: ..." or "a:PKEY: EC, (prime256v1); ..."
    algs = re.search(r"^\s+a:PKEY:\s*([^,;]+)(?:,\s*(?:(\d+) \(bit\)|\(([^)]+)\)))?;"
                     r"\s*sigalg:\s*(\S+)", text, re.M)
    valid = re.search(r"NotBefore:\s*(.+?);\s*NotAfter:\s*(.+)$", text, re.M)
    if not (subject or algs):
        return cert
    cert["subject"] = subject.group(1).strip() if subject else ""
    cert["issuer"] = issuer.group(1).strip() if issuer else ""
    if algs:
        cert["key_type"] = algs.group(1).strip()
        cert["key_bits"] = int(algs.group(2)) if algs.group(2) else None
        cert["curve"] = algs.group(3) or ""
        cert["signature_algorithm"] = algs.group(4)
        cert["post_quantum"] = bool(PQ_KEY.search(cert["key_type"])
                                    or PQ_KEY.search(cert["signature_algorithm"]))
    if valid:
        cert["not_before"] = valid.group(1).strip()
        cert["not_after"] = valid.group(2).strip()
    verify = re.search(r"^Verif(?:ication|y return code):\s*(.+)$", text, re.M)
    if verify:
        cert["verification"] = verify.group(1).strip()
    return cert


def probe(host, port, starttls, timeout):
    doc = {"tool": "tlsprobe", "host": host, "port": int(port),
           "starttls": starttls or "", "openssl": openssl_version(),
           "reachable": False, "tls": False, "default": None,
           "protocols": [], "groups": [], "certificate": {}, "errors": []}

    # A stock client offering every group it knows: what real traffic gets, and
    # the single cheapest proof the endpoint speaks TLS at all.
    facts, raw = s_client(host, port, starttls, timeout, ["-showcerts"])
    if facts is None:
        refused = re.search(r"(?i)(refused|unreachable|no route|timed? ?out|"
                            r"name or service not known|"
                            r"wrong version number|unexpected eof|"
                            r"alert [a-z ]+|error:[0-9A-F]+:[^\n]+)", raw)
        doc["errors"].append("no TLS handshake: %s" % (
            refused.group(1).strip() if refused else raw.strip()[:200] or "no answer"))
        doc["reachable"] = "refused" not in raw.lower() and raw != "timeout"
        return doc
    doc["reachable"] = doc["tls"] = True
    doc["default"] = facts
    doc["certificate"] = parse_certificate(raw)

    for label, flag in PROTOCOLS:
        got, _ = s_client(host, port, starttls, timeout,
                          [flag, "-cipher", LEGACY_CIPHERS]
                          if label in ("TLSv1.0", "TLSv1.1", "TLSv1.2")
                          else [flag])
        doc["protocols"].append({
            "name": label, "supported": bool(got and got["protocol"] == label),
            "cipher": got["cipher"] if got and got["protocol"] == label else ""})

    # TLS 1.3 only: no group other than the classical ones exists below it.
    tls13 = next(p for p in doc["protocols"] if p["name"] == "TLSv1.3")
    for kind, names in (("hybrid", HYBRID_GROUPS), ("pure", PURE_GROUPS),
                        ("classical", CLASSICAL_GROUPS)):
        for group in names:
            if not tls13["supported"]:
                doc["groups"].append({"name": group, "kind": kind, "accepted": False})
                continue
            # The server must *choose* this group from a list holding nothing
            # else: a handshake that completes with a different group would be
            # a fallback, not support.
            got, _ = s_client(host, port, starttls, timeout,
                              ["-tls1_3", "-groups", group])
            ok = bool(got and (got["group"] or "").lower() == group.lower())
            doc["groups"].append({"name": group, "kind": kind, "accepted": ok})
    return doc


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--starttls", default="", choices=["", "smtp", "imap", "pop3"])
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--output", default="")
    args = ap.parse_args()
    doc = probe(args.host, args.port, args.starttls, args.timeout)
    text = json.dumps(doc, indent=2)
    if args.output:
        with open(args.output, "w") as fh:
            fh.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
