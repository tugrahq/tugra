#!/usr/bin/env python3
"""Signs users in to Grafana through Tugra with a scripted browser and checks
who they are there. Then signs out and checks that Tugra signed out too.

Called by grafana.sh, which starts examples/grafana. Standard library only. The
scripted browser keeps cookies, follows redirects and sends the sign-in form; it
runs no JavaScript.
"""

import html.parser
import http.cookiejar
import json
import os
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

TUGRA = "http://localhost:8080"
GRAFANA = "http://localhost:3000"


class Form(html.parser.HTMLParser):
    """The fields of the form of a page."""

    def __init__(self):
        super().__init__()
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name"):
            self.fields[attrs["name"]] = attrs.get("value") or ""


class Browser:
    def __init__(self):
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def open(self, url, data=None, headers=None):
        request = urllib.request.Request(url, data=data, headers=headers or {})
        with self.opener.open(request, timeout=30) as response:
            return response.url, response.read().decode()

    def start_sign_in(self):
        """Presses "Sign in with Tugra" and returns where that ends."""
        return self.open(GRAFANA + "/login/generic_oauth")

    def sign_in(self, login, password):
        url, page = self.start_sign_in()
        assert url.startswith(TUGRA + "/t/acme/login?"), "no sign-in page: " + url
        form = Form()
        form.feed(page)
        fields = dict(form.fields, login=login, password=password)
        url, _ = self.open(url.split("?")[0], urllib.parse.urlencode(fields).encode(), {"Origin": TUGRA})
        assert url.startswith(GRAFANA), "the sign-in did not come back to Grafana: " + url

    def json(self, url):
        return json.loads(self.open(url)[1])


def call(method, url, headers, body=None):
    request = urllib.request.Request(url, data=body, method=method, headers=headers)
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read()
    return json.loads(raw) if raw else None


def wait_for(url):
    deadline = time.monotonic() + 180
    while True:
        try:
            urllib.request.urlopen(url, timeout=5).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(2)


def create_users():
    """Creates one user for each role of Grafana, and returns their passwords."""
    secret = os.environ["PROVISIONER_SECRET"]
    manager = urllib.request.HTTPPasswordMgrWithPriorAuth()
    manager.add_password(None, TUGRA, "provisioner", secret, is_authenticated=True)
    opener = urllib.request.build_opener(urllib.request.HTTPBasicAuthHandler(manager))
    with opener.open(TUGRA + "/system/oauth/token", b"grant_type=client_credentials&audience=tugra", timeout=30) as response:
        token = json.load(response)["access_token"]
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}

    users = []
    for name, role, grafana_role in (("ada", "grafana-admin", "Admin"), ("eve", "grafana-editor", "Editor"), ("bob", None, "Viewer")):
        password = secrets.token_urlsafe(24)
        body = {"username": name, "email": name + "@example.com", "name": name.title(), "password": password}
        user = call("POST", TUGRA + "/api/v1/tenants/acme/users", headers, json.dumps(body).encode())
        if role:
            call("PUT", "%s/api/v1/tenants/acme/users/%s/roles/%s" % (TUGRA, user["id"], role), headers)
        users.append((name, password, grafana_role))
    return users


def main():
    wait_for(TUGRA + "/readyz")
    wait_for(GRAFANA + "/api/health")
    for name, password, role in create_users():
        browser = Browser()
        browser.sign_in(name, password)
        user = browser.json(GRAFANA + "/api/user")
        assert (user["login"], user["email"], user["name"]) == (name, name + "@example.com", name.title()), user
        orgs = browser.json(GRAFANA + "/api/user/orgs")
        assert [org["role"] for org in orgs] == [role], orgs
        print("ok  %s is signed in to Grafana as %s" % (name, role))

        # Grafana sends the browser to the logout endpoint of Tugra, which sends
        # it back. The next sign-in has to ask for the password again.
        url, _ = browser.open(GRAFANA + "/logout")
        assert url == GRAFANA + "/login", "after the sign-out: " + url
        try:
            browser.open(GRAFANA + "/api/user")
            raise AssertionError("still signed in to Grafana")
        except urllib.error.HTTPError as e:
            assert e.code == 401, e
        url, _ = browser.start_sign_in()
        assert url.startswith(TUGRA + "/t/acme/login?"), "Tugra did not sign out: " + url
        print("ok  %s is signed out of Grafana and Tugra" % name)


if __name__ == "__main__":
    main()
