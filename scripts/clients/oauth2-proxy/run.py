#!/usr/bin/env python3
"""Signs users in to oauth2-proxy through Tugra with a scripted browser, checks
the headers that the proxy sets for the upstream (user, email, groups from the
claim `roles`), the refusal of a user without the allowed group, and the
sign-out. Called by run.sh, which starts compose.yaml next to this file.
"""

import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import browser  # noqa: E402

TUGRA = "http://tugra.test:18082"
PROXY = "http://localhost:14180"
ARTIFACTS = os.environ.get("CLIENTS_ARTIFACTS", "test-results/clients")


class Answer:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body


def status_of(b, url):
    """The status and headers of a page, also when it is an error."""
    try:
        with_headers = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(b.jar)).open(url, timeout=30)
        return Answer(with_headers.status, with_headers.headers, with_headers.read().decode(errors="replace"))
    except urllib.error.HTTPError as e:
        return Answer(e.code, e.headers, e.read().decode(errors="replace"))


def main():
    browser.wait_for(TUGRA + "/readyz")
    browser.wait_for(PROXY + "/ping")
    headers = browser.provisioner(TUGRA, os.environ["PROVISIONER_SECRET"])
    users = {}
    for name, role in (("ada", "proxy-user"), ("bob", None)):
        users[name] = secrets.token_urlsafe(24)
        browser.create_user(TUGRA, headers, "acme", name, users[name], role=role, verified=True)

    b = browser.Browser()
    try:
        check(b, users)
    except BaseException:
        b.dump(ARTIFACTS, "oauth2-proxy")
        raise


def check(b, users):
    # Not signed in: the auth check says 401, as a reverse proxy needs it.
    assert status_of(b, PROXY + "/oauth2/auth").status == 401
    print("ok  without a sign-in the auth check answers 401")

    url, _ = b.sign_in(PROXY + "/oauth2/start?rd=%2Fprotected", "ada", users["ada"], TUGRA)
    assert url == PROXY + "/protected", "the sign-in did not come back to the proxy: " + url
    answer = status_of(b, PROXY + "/oauth2/auth")
    assert answer.status == 202, "auth check after the sign-in: %d" % answer.status
    got = {k: answer.headers.get(k) for k in ("X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Groups")}
    assert got["X-Auth-Request-Email"] == "ada@example.com", got
    assert "proxy-user" in (got["X-Auth-Request-Groups"] or "").split(","), got
    print("ok  ada is signed in with the email %s and the groups %s" % (got["X-Auth-Request-Email"], got["X-Auth-Request-Groups"]))

    # The proxy ends its own session and calls the logout endpoint with the
    # ID token (backend logout), then sends the browser to Tugra's page.
    rd = TUGRA + "/t/acme/logout?" + urllib.parse.urlencode({"client_id": "proxy", "post_logout_redirect_uri": PROXY + "/signed-out"})
    url, _ = b.open(PROXY + "/oauth2/sign_out?rd=" + urllib.parse.quote(rd, safe=""))
    assert url.startswith(PROXY + "/signed-out"), "after the sign-out: " + url
    assert status_of(b, PROXY + "/oauth2/auth").status == 401, "still signed in to the proxy"
    url, _ = b.open(PROXY + "/oauth2/start?rd=%2F")
    assert url.startswith(TUGRA + "/t/acme/login?"), "Tugra did not sign out: " + url
    print("ok  ada is signed out of the proxy and of Tugra")

    # A user without the allowed group is refused.
    b = browser.Browser(b.pages)
    try:
        b.sign_in(PROXY + "/oauth2/start?rd=%2F", "bob", users["bob"], TUGRA)
        raise AssertionError("bob got in without the group")
    except urllib.error.HTTPError as e:
        assert e.code == 403, e
    assert status_of(b, PROXY + "/oauth2/auth").status == 401
    print("ok  bob without the group proxy-user gets 403")


if __name__ == "__main__":
    main()
