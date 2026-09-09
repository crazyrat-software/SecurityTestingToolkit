"""Deliberately insecure sample used to smoke-test sastkit. Do not deploy."""

import hashlib
import os
import pickle
import sqlite3
import subprocess

import flask
import requests
import yaml

app = flask.Flask(__name__)

# Hard-coded credentials — should be caught by gitleaks, trufflehog, trivy, semgrep.
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
DB_PASSWORD = "sup3rs3cret-production-password"
STRIPE_KEY = "sk_live_4eC39HqLyjWDarjtT1zdp7dcasdfghjklqwertyuiop"


@app.route("/user")
def get_user():
    # SQL injection — CWE-89.
    user_id = flask.request.args.get("id")
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE id = '%s'" % user_id)
    return str(cur.fetchall())


@app.route("/ping")
def ping():
    # Command injection — CWE-78.
    host = flask.request.args.get("host")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/render")
def render():
    # Server-side template injection — CWE-1336.
    name = flask.request.args.get("name")
    return flask.render_template_string("<h1>Hello %s</h1>" % name)


@app.route("/load", methods=["POST"])
def load():
    # Insecure deserialisation — CWE-502.
    return str(pickle.loads(flask.request.data))


@app.route("/config", methods=["POST"])
def config():
    # Unsafe YAML load — CWE-502.
    return str(yaml.load(flask.request.data))


def token_for(user):
    # Weak hash for a security purpose — CWE-327.
    return hashlib.md5(user.encode()).hexdigest()


def fetch(url):
    # TLS verification disabled — CWE-295.
    return requests.get(url, verify=False, timeout=10)


def run_migration(script):
    # eval on caller-supplied input — CWE-95.
    return eval(script)


if __name__ == "__main__":
    # Debug mode bound to every interface — CWE-489.
    app.run(host="0.0.0.0", debug=True, port=int(os.environ.get("PORT", 5000)))
