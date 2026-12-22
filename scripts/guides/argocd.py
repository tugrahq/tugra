#!/usr/bin/env python3
"""Signs users in to Argo CD through Tugra, in the web interface (a scripted
browser, no JavaScript) and with `argocd login --sso`, and checks the groups
and what each group may do. Then signs out and checks that Tugra signed out too.

Called by argocd.sh, which makes the cluster and starts Tugra. Standard library
only, and the helpers of scripts/clients.
"""

import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "clients"))
import browser  # noqa: E402

# The certificates of the test (Tugra's own, and the one that Argo CD makes
# for itself on localhost) are not the point of this check: Argo CD verifies
# Tugra's certificate with `rootCA`, which the check covers on the server side.
ssl._create_default_https_context = ssl._create_unverified_context

TUGRA = "https://%s:8443" % os.environ["TUGRA_HOST"]
ARGOCD = "https://localhost:8081"
ARGOCD_BIN = os.environ["ARGOCD_BIN"]
WORK = os.environ["WORK"]
ARTIFACTS = os.environ.get("GUIDES_ARTIFACTS", "test-results/guides")
# Only for a run again on the same Tugra (KEEP=1): other names for the users.
SUFFIX = os.environ.get("USER_SUFFIX", "")


def can_i(b, resource, action):
    """What Argo CD answers to `argocd account can-i`."""
    answer = b.json("%s/api/v1/account/can-i/%s/%s/%s" % (ARGOCD, resource, action, urllib.parse.quote("default/example", safe="")))
    return answer["value"]


def main():
    headers = browser.provisioner(TUGRA, os.environ["PROVISIONER_SECRET"])
    users = {}
    # name, role, what the role may do: create an application, look at one
    for name, role, create, get in (
        ("ada" + SUFFIX, "argocd-admin", "yes", "yes"),
        ("ray" + SUFFIX, "argocd-readonly", "no", "yes"),
        ("bob" + SUFFIX, None, "no", "no"),
    ):
        users[name] = secrets.token_urlsafe(24)
        browser.create_user(TUGRA, headers, "acme", name, users[name], role=role)
        b = browser.Browser()
        try:
            web(b, name, users[name], role, create, get)
        except BaseException:
            b.dump(ARTIFACTS, "argocd-" + name)
            raise
    cli("ada" + SUFFIX, users["ada" + SUFFIX])


def web(b, name, password, role, create, get):
    url, _ = b.sign_in(ARGOCD + "/auth/login", name, password, TUGRA)
    assert url.startswith(ARGOCD), "the sign-in did not come back to Argo CD: " + url
    info = b.json(ARGOCD + "/api/v1/session/userinfo")
    assert info.get("loggedIn") is True, info
    assert info.get("iss") == TUGRA + "/t/acme", info
    groups = info.get("groups") or []
    assert groups == ([role] if role else []), "groups of %s: %s" % (name, groups)
    assert can_i(b, "applications", "create") == create, "%s may create applications: %s" % (name, can_i(b, "applications", "create"))
    assert can_i(b, "applications", "get") == get, "%s may get applications: %s" % (name, can_i(b, "applications", "get"))
    assert can_i(b, "applications", "sync") == create, "%s may sync applications" % name
    print("ok  %s is signed in to Argo CD with the groups %s: create %s, get %s" % (name, groups, create, get))

    # The sign-out of the web interface ends the session of Argo CD and sends the
    # browser to the end session endpoint of Tugra, which sends it back.
    url, _ = b.open(ARGOCD + "/auth/logout")
    assert url.rstrip("/") == ARGOCD, "after the sign-out: " + url
    assert b.json(ARGOCD + "/api/v1/session/userinfo").get("loggedIn") is not True, "still signed in to Argo CD"
    url, _ = b.open(ARGOCD + "/auth/login")
    assert url.startswith(TUGRA + "/t/acme/login?"), "Tugra did not sign out: " + url
    print("ok  %s is signed out of Argo CD and of Tugra: the next sign-in asks for the password" % name)


def wait_for_port(port, seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=2).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def cli(name, password):
    """argocd login --sso: the CLI prints the address that it would open, the
    scripted browser signs in there, and the answer goes to the port of the CLI."""
    config = os.path.join(WORK, "argocd-config")
    proc = subprocess.Popen(
        [ARGOCD_BIN, "login", "localhost:8081", "--sso", "--sso-launch-browser=false", "--insecure", "--config", config],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=dict(os.environ, BROWSER="true"),
    )
    try:
        out, address = "", None
        for line in proc.stdout:
            out += line
            m = re.search(r"https://\S+/authorize\?\S+", line)
            if m:
                address = m.group(0)
                break
        assert address, "the CLI printed no sign-in address:\n" + out
        wait_for_port(8085)
        b = browser.Browser()
        url, _ = b.sign_in(address, name, password, TUGRA, stop="http://localhost:8085")
        assert url.startswith("http://localhost:8085/auth/callback"), "the CLI got no callback: " + url
        try:
            urllib.request.urlopen(url, timeout=30).close()
        except OSError as e:
            raise AssertionError("the CLI did not take the callback (%s), its output:\n%s" % (e, out + (proc.stdout.read() if proc.poll() is not None else "")))
        out += proc.stdout.read()
        assert proc.wait(timeout=60) == 0, "argocd login failed:\n" + out
    finally:
        if proc.poll() is None:
            proc.kill()
    info = subprocess.run([ARGOCD_BIN, "account", "get-user-info", "--config", config],
                          check=True, capture_output=True, text=True, env=os.environ).stdout
    assert re.search(r"Logged In:\s+true", info) and "argocd-admin" in info, info
    allowed = subprocess.run([ARGOCD_BIN, "account", "can-i", "create", "applications", "default/example", "--config", config],
                             check=True, capture_output=True, text=True, env=os.environ).stdout.strip()
    assert allowed == "yes", allowed
    print("ok  %s is signed in with the argocd CLI (--sso) and may create applications" % name)


if __name__ == "__main__":
    main()
