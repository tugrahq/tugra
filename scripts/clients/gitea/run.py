#!/usr/bin/env python3
"""Signs users in to Gitea through Tugra with a scripted browser, checks who
they are in Gitea (user name, email, name, administrator by the role in the
claim `roles`) and the sign-out, which Gitea sends on to Tugra. Called by run.sh, which starts compose.yaml
next to this file.
"""

import os
import secrets
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import browser  # noqa: E402

TUGRA = "http://tugra.test:18081"
GITEA = "http://localhost:13000"
ARTIFACTS = os.environ.get("CLIENTS_ARTIFACTS", "test-results/clients")
HERE = os.path.dirname(os.path.abspath(__file__))


def gitea(*args):
    """Runs the command line of Gitea in its container."""
    command = ["docker", "compose", "-p", "tugra-clients-gitea", "-f", os.path.join(HERE, "compose.yaml"),
               "exec", "-T", "-u", "git", "gitea", "gitea", *args]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def add_source():
    """Adds Tugra as the authentication source, the way the Gitea documentation
    does it from the command line."""
    gitea(
        "admin", "auth", "add-oauth",
        "--name", "tugra", "--provider", "openidConnect",
        "--key", "gitea", "--secret", os.environ["GITEA_CLIENT_SECRET"],
        "--auto-discover-url", TUGRA + "/t/acme/.well-known/openid-configuration",
        "--scopes", "openid", "--scopes", "profile", "--scopes", "email",
        "--group-claim-name", "roles", "--admin-group", "gitea-admin",
    )


def main():
    browser.wait_for(TUGRA + "/readyz")
    browser.wait_for(GITEA + "/api/healthz")
    add_source()
    headers = browser.provisioner(TUGRA, os.environ["PROVISIONER_SECRET"])
    # Gitea makes its first user an administrator, whatever the claims say: give
    # it a local one, so that the role is the only way to be an administrator.
    gitea("admin", "user", "create", "--admin", "--username", "local-admin", "--email", "local-admin@example.com",
          "--random-password", "--must-change-password=false")
    for name, role, admin in (("ada", "gitea-admin", True), ("bob", None, False)):
        password = secrets.token_urlsafe(24)
        browser.create_user(TUGRA, headers, "acme", name, password, role=role)
        b = browser.Browser()
        try:
            check(b, name, password, admin)
        except BaseException:
            b.dump(ARTIFACTS, "gitea-" + name)
            raise


def check(b, name, password, admin):
    url, _ = b.sign_in(GITEA + "/user/oauth2/tugra", name, password, TUGRA)
    assert url.startswith(GITEA), "the sign-in did not come back to Gitea: " + url
    _, page = b.open(GITEA + "/")
    assert "<title>%s - Dashboard" % name.title() in page, "the dashboard is not the one of " + name
    row = [line.split() for line in gitea("admin", "user", "list").splitlines() if line.split()[1:2] == [name]][0]
    assert row[2] == name + "@example.com", row
    assert row[4] == ("true" if admin else "false"), "IsAdmin of %s is %s" % (name, row[4])
    print("ok  %s is signed in to Gitea%s" % (name, " as an administrator" if admin else " as an ordinary user"))

    # Gitea ends its own session and sends the browser to the end session
    # endpoint of Tugra, which it finds in the discovery document.
    url, _ = b.open(GITEA + "/user/logout")
    assert url == GITEA + "/", "after the sign-out: " + url
    url, _ = b.open(GITEA + "/user/settings")
    assert "/user/login" in url, "still signed in to Gitea: " + url
    print("ok  %s is signed out of Gitea" % name)
    url, _ = b.open(GITEA + "/user/oauth2/tugra")
    assert url.startswith(TUGRA + "/t/acme/login?"), "Tugra did not sign out: " + url
    print("ok  %s is signed out of Tugra: the next sign-in asks for the password" % name)


if __name__ == "__main__":
    main()
