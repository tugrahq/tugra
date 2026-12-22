#!/usr/bin/env python3
"""Runs a relying party built with an OpenID library against Tugra: the Go,
Node or Python program of test/clients. Called by run.sh, which starts Tugra
(compose.yaml) and sets the environment.

The program does everything that a library does (discovery, PKCE, the code
exchange, the ID token, UserInfo, refresh, revocation, the sign-out URL) and
asks this script for the one thing a library cannot do, the browser: it prints
`AUTH <url>`, this script signs in and answers `CALLBACK <url>`; it prints
`LOGOUT <url>`, this script opens the page. Each program runs three times: the
confidential client with the secret in the header, in the body, and the public
client.

Usage: run.py go|node|python
"""

import base64
import hashlib
import os
import subprocess
import sys
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import browser  # noqa: E402

TUGRA = "http://localhost:18080"
TENANT = TUGRA + "/t/acme"
REDIRECT = "http://127.0.0.1:8085/callback"
LOGGED_OUT = "http://127.0.0.1:8085/logged-out"
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
ARTIFACTS = os.environ.get("CLIENTS_ARTIFACTS", os.path.join(ROOT, "test-results", "clients"))

COMMANDS = {
    "go": (["go", "run", "."], "test/clients/go"),
    "node": (["node", "main.mjs"], "test/clients/node"),
    "python": ([os.environ.get("CLIENTS_PYTHON", "python3"), "main.py"], "test/clients/python"),
}
# client, how it authenticates
CASES = [("lib", "basic"), ("lib", "post"), ("lib-public", "none")]


def sso_active(b):
    """Whether the single sign-on session of the browser is alive, asked the way
    a library would: prompt=none."""
    verifier = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=").decode()
    query = urllib.parse.urlencode({
        "client_id": "lib-public", "response_type": "code", "redirect_uri": REDIRECT, "scope": "openid",
        "state": "s", "prompt": "none", "code_challenge": challenge, "code_challenge_method": "S256",
    })
    url, _ = b.open(TENANT + "/authorize?" + query, stop=REDIRECT)
    answer = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
    if "code" in answer:
        return True
    assert answer.get("error") == ["login_required"], "prompt=none: " + url
    return False


def run_case(language, client, style, password):
    global b
    b = browser.Browser()
    command, directory = COMMANDS[language]
    env = dict(
        os.environ, ISSUER=TENANT, CLIENT_ID=client, CLIENT_SECRET=os.environ["LIB_CLIENT_SECRET"] if style != "none" else "",
        AUTH_STYLE=style, REDIRECT_URI=REDIRECT, POST_LOGOUT_URI=LOGGED_OUT,
    )
    proc = subprocess.Popen(command, cwd=os.path.join(ROOT, directory), env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    steps, stderr = [], ""
    try:
        for line in proc.stdout:
            line = line.rstrip("\n")
            if line.startswith("ok "):
                steps.append(line[3:])
            elif line.startswith("AUTH "):
                url, _ = b.sign_in(line[5:], "alice", password, TUGRA, stop=REDIRECT)
                assert url.startswith(REDIRECT + "?"), "the sign-in did not end at the redirect URI: " + url
                proc.stdin.write("CALLBACK " + url + "\n")
                proc.stdin.flush()
            elif line.startswith("LOGOUT "):
                assert sso_active(b), "no single sign-on session before the sign-out"
                url, _ = b.open(line[7:], stop=LOGGED_OUT)
                assert url == LOGGED_OUT + "?state=bye", "after the sign-out: " + url
                assert not sso_active(b), "the single sign-on session survived the sign-out"
                steps.append("end session ends the single sign-on session")
        stderr = proc.stderr.read()
        if proc.wait() != 0:
            raise AssertionError(stderr.strip() or "exit status %d" % proc.returncode)
    except BaseException:
        proc.kill()
        os.makedirs(ARTIFACTS, exist_ok=True)
        b.dump(ARTIFACTS, "%s-%s-%s" % (language, client, style))
        with open(os.path.join(ARTIFACTS, "%s-%s-%s.stderr" % (language, client, style)), "w") as f:
            f.write(stderr or (proc.stderr.read() if proc.stderr else ""))
        raise
    return steps


def main():
    language = sys.argv[1]
    browser.wait_for(TUGRA + "/readyz")
    headers = browser.provisioner(TUGRA, os.environ["PROVISIONER_SECRET"])
    password = base64.urlsafe_b64encode(os.urandom(18)).decode()
    browser.create_user(TUGRA, headers, "acme", "alice", password, role="lib-admin")
    for client, style in CASES:
        steps = run_case(language, client, style, password)
        print("ok  %s, %s, client %s (%s): %s" % (language, "secret in the " + {"basic": "header", "post": "body"}[style] if style != "none" else "public client", client, style, ", ".join(steps)))


if __name__ == "__main__":
    main()
