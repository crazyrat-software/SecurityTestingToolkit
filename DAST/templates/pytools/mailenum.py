#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2025 Tomasz Zysko (CrazyRat) <https://crazyrat.ninja>
"""mailenum - stdlib-only SMTP/IMAP/POP3 user enumeration for dastkit.

Comparative enumeration: every candidate user is tested and the server
response is compared against a guaranteed-invalid control user. A differing
response marks the candidate as "valid"; an identical response as
"invalid"; non-standard / ambiguous behaviour is flagged "ambiguous".

Services are auto-selected from the ports that are reachable.

Usage:
  mailenum.py --host HOST --users FILE \
      [--smtp 25] [--smtps 465] [--imap 143] [--imaps 993] \
      [--pop3 110] [--pops 995] [--timeout 10] [--output FILE]

Output: single JSON document on stdout (and to --output when given).
"""
import argparse
import imaplib
import json
import poplib
import random
import smtplib
import socket
import ssl
import string
import sys

CONTROL_PREFIX = "dkctl"


def rand_user(n=10):
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=n))


def norm(text):
    return (text or "").strip().upper()


def base_doc(host, results, errors):
    return {"tool": "mailenum", "host": host, "results": results, "errors": errors}


def check_tcp(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def smtp_enum(host, port, implicit_tls, users, control, timeout, out):
    results = []
    try:
        if implicit_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            srv = smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx)
        else:
            srv = smtplib.SMTP(host, port, timeout=timeout)
        srv.ehlo()
        if not implicit_tls and has_extn(srv, "starttls"):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            srv.starttls(context=ctx)
            srv.ehlo()

        def probe(user, cmd):
            try:
                code, msg = cmd(user)
                return code, msg.decode(errors="replace")
            except smtplib.SMTPRecipientsRefused as e:
                return 550, str(e)
            except smtplib.SMTPException as e:
                return None, str(e)

        for method, cmd in (("vrfy", srv.user), ("expn", srv.expn)):
            try:
                ccode, cmsg = probe(control, cmd)
            except Exception:
                ccode, cmsg = None, "control-probe-failed"
            for u in users:
                try:
                    code, msg = probe(u, cmd)
                except Exception as e:
                    code, msg = None, str(e)
                if code is None and ccode is None:
                    res = "ambiguous"
                elif code is not None and ccode is not None and (code, norm(msg)) == (ccode, norm(cmsg)):
                    res = "invalid"
                elif code is not None and ccode is not None and code in (250, 251):
                    res = "valid"
                else:
                    res = "ambiguous"
                results.append({
                    "service": "smtp", "port": port, "user": u,
                    "method": method, "result": res,
                    "evidence": "%s %r" % (code, msg[:200]),
                })
        srv.quit()
    except Exception as e:
        return {"service": "smtp", "port": port, "error": str(e)}
    return {"service": "smtp", "port": port, "results": results}


def has_extn(srv, ext):
    try:
        return ext in [x.lower() for x in srv.esmtp_features]
    except Exception:
        return False


def imap_enum(host, port, use_tls, users, control, timeout, out):
    results = []
    try:
        badpass = "dk-wrong-pass-" + rand_user(6)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            srv = imaplib.IMAP4_SSL(host, port, timeout=timeout, ssl_context=ctx)
        else:
            srv = imaplib.IMAP4(host, port, timeout=timeout)
            try:
                srv.starttls()
            except Exception:
                pass

        def login_err(user):
            try:
                srv.login(user, badpass)
                return "LOGIN-SUCCEEDED-UNEXPECTED"
            except imaplib.IMAP4.error as e:
                return str(e)

        cerr = login_err(control)
        for u in users:
            err = login_err(u)
            if err == "LOGIN-SUCCEEDED-UNEXPECTED":
                res = "valid"
            elif err == cerr:
                res = "invalid"
            else:
                res = "ambiguous"
            results.append({
                "service": "imap", "port": port, "user": u,
                "method": "login-compare", "result": res,
                "evidence": "control=%r candidate=%r" % (cerr[:120], err[:200]),
            })
        try:
            srv.logout()
        except Exception:
            pass
    except Exception as e:
        return {"service": "imap", "port": port, "error": str(e)}
    return {"service": "imap", "port": port, "results": results}


def pop3_enum(host, port, use_tls, users, control, timeout, out):
    results = []
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            srv = poplib.POP3_SSL(host, port, timeout=timeout, context=ctx)
        else:
            srv = poplib.POP3(host, port, timeout=timeout)
            try:
                srv.putcmd("stls")
                srv.readresponse()
            except Exception:
                pass

        def user_resp(user):
            try:
                srv.user(user)
                code, msg = srv.readresp()
                return code, msg.decode(errors="replace")
            except poplib.error_proto as e:
                return None, str(e)

        ccode, cmsg = user_resp(control)
        for u in users:
            code, msg = user_resp(u)
            if (code, norm(msg)) == (ccode, norm(cmsg)):
                res = "invalid"
            elif code is not None and code == 334 and "USER" in norm(msg):
                res = "ambiguous"  # server requires PASS; USER alone is inconclusive
            else:
                res = "ambiguous"
            if code is not None and norm(msg) and ("NO" in norm(msg).split()[0] if norm(msg) else False):
                res = "invalid"
            results.append({
                "service": "pop3", "port": port, "user": u,
                "method": "user-compare", "result": res,
                "evidence": "%s %r" % (code, msg[:200]),
            })
        try:
            srv.quit()
        except Exception:
            pass
    except Exception as e:
        return {"service": "pop3", "port": port, "error": str(e)}
    return {"service": "pop3", "port": port, "results": results}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--users", required=True, help="wordlist file, one user per line")
    ap.add_argument("--smtp", type=int, default=25)
    ap.add_argument("--smtps", type=int, default=465)
    ap.add_argument("--imap", type=int, default=143)
    ap.add_argument("--imaps", type=int, default=993)
    ap.add_argument("--pop3", type=int, default=110)
    ap.add_argument("--pops", type=int, default=995)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--output", default=None)
    args = ap.parse_args()

    users = []
    try:
        with open(args.users) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    users.append(line)
    except OSError as e:
        print(json.dumps({"tool": "mailenum", "error": "wordlist: %s" % e}))
        return 1
    if not users:
        users = ["admin"]

    control = CONTROL_PREFIX + rand_user(8)
    out = []
    errors = []

    if check_tcp(args.host, args.smtp, args.timeout):
        r = smtp_enum(args.host, args.smtp, False, users, control, args.timeout, out)
        (out if "results" in r else errors).append(r)
    elif check_tcp(args.host, args.smtps, args.timeout):
        r = smtp_enum(args.host, args.smtps, True, users, control, args.timeout, out)
        (out if "results" in r else errors).append(r)

    if check_tcp(args.host, args.imaps, args.timeout):
        r = imap_enum(args.host, args.imaps, True, users, control, args.timeout, out)
        (out if "results" in r else errors).append(r)
    elif check_tcp(args.host, args.imap, args.timeout):
        r = imap_enum(args.host, args.imap, False, users, control, args.timeout, out)
        (out if "results" in r else errors).append(r)

    if check_tcp(args.host, args.pops, args.timeout):
        r = pop3_enum(args.host, args.pops, True, users, control, args.timeout, out)
        (out if "results" in r else errors).append(r)
    elif check_tcp(args.host, args.pop3, args.timeout):
        r = pop3_enum(args.host, args.pop3, False, users, control, args.timeout, out)
        (out if "results" in r else errors).append(r)

    doc = base_doc(args.host, out, errors)
    text = json.dumps(doc, indent=2)
    print(text)
    if args.output:
        with open(args.output, "w") as f:
            f.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
