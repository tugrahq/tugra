#!/usr/bin/env python3
"""Runs the Config OP and Basic OP plans and compares them with expected.json.

Called by run.sh, which starts the services. It uses the REST API of the suite
and only the standard library.
"""

import json
import os
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SUITE = "https://127.0.0.1:" + os.environ.get("SUITE_PORT", "18443") + "/"
# The browser of the suite and the suite itself reach Tugra under this name.
ISSUER = "https://tugra.test/t/conf"
# (plan, variant, the ids of the two clients). The plans of docs/certification.md.
STATIC = {"server_metadata": "discovery", "client_registration": "static_client"}
LOGOUT = {"client_registration": "static_client", "response_type": "code"}
PLANS = [
    ("oidcc-config-certification-test-plan", {}, ("one", "two")),
    ("oidcc-basic-certification-test-plan", STATIC, ("one", "two")),
    ("oidcc-rp-initiated-logout-certification-test-plan", LOGOUT, ("logout-one", "logout-two")),
    ("oidcc-backchannel-rp-initiated-logout-certification-test-plan", LOGOUT, ("backchannel-one", "backchannel-two")),
]
LOG_DIR = os.environ.get("LOG_DIR", "")  # where the log package of each plan is saved
TIMEOUT = 180  # seconds for one test


def compose_exec(*args):
    """Runs curl inside the network of the services, where tugra.test resolves."""
    compose = ["docker", "compose", "-f", os.path.join(os.path.dirname(__file__), "compose.yaml")]
    out = subprocess.run(compose + ["exec", "-T", "tls", "curl", "-sSf", "--cacert", "/certs/tls.crt", *args], check=True, capture_output=True)
    return json.loads(out.stdout)


def create_user():
    token = compose_exec(
        "-u", "setup:" + os.environ["SETUP_SECRET"], "--data", "grant_type=client_credentials&audience=tugra",
        ISSUER + "/oauth/token",
    )["access_token"]
    password = secrets.token_urlsafe(24)
    user = {"username": "conformance", "email": "conformance@example.com", "name": "Conformance User", "password": password}
    compose_exec(
        "-H", "Authorization: Bearer " + token, "-H", "Content-Type: application/json", "--data", json.dumps(user),
        "https://tugra.test/api/v1/tenants/conf/users",
    )
    return user["username"], password


def browser(login, password, error_page=False):
    """What the headless browser of the suite does with the pages of Tugra."""
    callback = {"task": "Callback", "match": "*/test/*/callback*", "commands": [["wait", "id", "submission_complete", 10]]}
    if error_page:
        # The request is refused with a page. The page is the evidence.
        tasks = [{
            "task": "Error page", "match": ISSUER + "/authorize*",
            "commands": [["wait", "xpath", "//h1", 10, "Cannot sign in", "update-image-placeholder"]],
        }]
    else:
        tasks = [
            {
                "task": "Sign in", "optional": True, "match": ISSUER + "/login*",
                "commands": [
                    # Where a test asks for a second sign-in, the page is the evidence.
                    ["wait", "xpath", "//h1", 10, "Sign in", "update-image-placeholder-optional"],
                    ["text", "id", "login", login],
                    ["text", "id", "password", password],
                    ["click", "xpath", "//button[@type='submit']"],
                ],
            },
            callback,
        ]
    return [{"match": ISSUER + "/authorize*", "tasks": tasks}]


def logout_browser(login, password, tasks=None):
    """The sign-in as before, and the pages of the end session endpoint. Where a test
    asks for a screenshot of a page, the page is the evidence. Tasks with another
    URL than the current one are skipped, so one list serves every way a test ends."""
    logout = ISSUER + "/logout*"
    back = "*/test/*/post_logout_redirect*"
    signed_out = dict(page("^Signed out$"), optional=True)
    redirect = {"task": "Back at the application", "optional": True, "match": back, "commands": [["wait", "xpath", "//body", 10]]}
    return [browser(login, password)[0], {"match": logout, "tasks": tasks or [signed_out, redirect]}]


# What the browser does where a test of the logout plans ends in a page of Tugra.
def page(title, placeholder=True):
    commands = [["wait", "xpath", "//h1", 10, title, "update-image-placeholder" if placeholder else None]]
    commands[0] = [part for part in commands[0] if part is not None]
    return {"task": "Page of the end session endpoint", "match": ISSUER + "/logout*", "commands": commands}


def confirm():
    """Where Tugra asks first (no valid hint): the button is pressed."""
    task = page("^Sign out$", placeholder=False)
    task["commands"].append(["click", "xpath", "//button[@type='submit']"])
    return task


LOGOUT_PAGES = {
    "oidcc-rp-initiated-logout-bad-post-logout-redirect-uri": [page("^Cannot sign out$")],
    "oidcc-rp-initiated-logout-query-added-to-post-logout-redirect-uri": [page("^Cannot sign out$")],
    "oidcc-rp-initiated-logout-modified-id-token-hint": [page("^Sign out$")],
    "oidcc-rp-initiated-logout-bad-id-token-hint": [page("^Sign out$")],
    "oidcc-rp-initiated-logout-no-id-token-hint": [page("^Sign out$")],
    "oidcc-rp-initiated-logout-no-params": [confirm(), page("^Signed out$")],
    "oidcc-rp-initiated-logout-only-state": [confirm(), page("^Signed out$")],
}


def configuration(login, password, clients):
    def client(name, variable):
        return {"client_id": name, "client_secret": os.environ[variable]}

    logout = clients[0].startswith(("logout", "backchannel"))
    if logout:
        overrides = {module: {"browser": logout_browser(login, password, tasks)} for module, tasks in LOGOUT_PAGES.items()}
    else:
        overrides = {
            module: {"browser": browser(login, password, error_page=True)}
            for module in ("oidcc-ensure-registered-redirect-uri", "oidcc-ensure-request-object-with-redirect-uri")
        }
    secrets_of = {
        "one": "CLIENT_ONE_SECRET", "two": "CLIENT_TWO_SECRET",
        "logout-one": "LOGOUT_ONE_SECRET", "logout-two": "LOGOUT_TWO_SECRET",
        "backchannel-one": "BACKCHANNEL_ONE_SECRET", "backchannel-two": "BACKCHANNEL_TWO_SECRET",
    }

    return {
        "alias": "tugra",
        "description": "Tugra, local run",
        "server": {"discoveryUrl": ISSUER + "/.well-known/openid-configuration"},
        "client": client(clients[0], secrets_of[clients[0]]),
        "client2": client(clients[1], secrets_of[clients[1]]),
        "client_secret_post": client("post", "CLIENT_POST_SECRET"),
        "browser": logout_browser(login, password) if logout else browser(login, password),
        "override": overrides,
    }


# The certificate that run.sh made for this run, for the suite and for Tugra.
CONTEXT = ssl.create_default_context(cafile=os.path.join(os.environ.get("CERT_DIR", "."), "tls.crt"))


def api(method, path, params=None, body=None):
    url = SUITE + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, context=CONTEXT, timeout=90) as response:
        raw = response.read()
    return json.loads(raw) if raw else None


def wait_for_suite():
    deadline = time.monotonic() + 300
    while True:
        try:
            api("GET", "api/runner/available")
            return
        except (urllib.error.URLError, OSError, ValueError):
            if time.monotonic() > deadline:
                raise
            time.sleep(3)


def run_test(plan, module):
    params = {"test": module["testModule"], "plan": plan}
    if module.get("variant"):
        params["variant"] = json.dumps(module["variant"])
    test = api("POST", "api/runner", params)["id"]
    deadline = time.monotonic() + TIMEOUT
    started = False
    info = {}
    while time.monotonic() < deadline:
        info = api("GET", "api/info/" + test)
        if info["status"] in ("FINISHED", "INTERRUPTED"):
            return test, info["status"], info.get("result") or "UNKNOWN"
        if info["status"] == "CONFIGURED" and not started:
            api("POST", "api/runner/" + test)
            started = True
        time.sleep(1)
    return test, info.get("status", "UNKNOWN"), info.get("result") or "UNKNOWN"


def problems(test):
    """The conditions of a test that did not succeed, as (name, line)."""
    return [
        (entry.get("src"), "%s %s: %s" % (entry["result"], entry.get("src"), entry.get("msg")))
        for entry in api("GET", "api/log/" + test)
        if entry.get("result") in ("FAILURE", "WARNING")
    ]


def check(expected, outcome, found):
    """Whether a test did as well as expected.json says: it passed, or it has the
    listed result and no failed or warning condition that is not listed."""
    if outcome == "PASSED":
        return True
    return outcome == expected.get("result") and all(name in expected.get("conditions", []) for name, _ in found)


def export_logs(plan_id, name):
    """Saves the log package of a plan, the zip that the Foundation asks for."""
    if not LOG_DIR:
        return
    os.makedirs(LOG_DIR, exist_ok=True)
    with urllib.request.urlopen(SUITE + "api/plan/export/" + plan_id, context=CONTEXT, timeout=300) as response:
        data = response.read()
    with open(os.path.join(LOG_DIR, name + ".zip"), "wb") as f:
        f.write(data)
    print("   log package: %s.zip (%d bytes)" % (name, len(data)), flush=True)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "expected.json")) as f:
        expected = json.load(f)
    wait_for_suite()
    user = create_user()
    only = set(sys.argv[1:])
    unexpected, total = [], {}
    for name, variant, clients in PLANS:
        params = {"planName": name}
        if variant:
            params["variant"] = json.dumps(variant)
        plan = api("POST", "api/plan", params, configuration(*user, clients))
        print("== %s (%d tests)" % (name, len(plan["modules"])), flush=True)
        ran = 0
        for module in plan["modules"]:
            test_name = module["testModule"]
            if only and test_name not in only and name not in only:
                continue
            ran += 1
            test, status, result = run_test(plan["id"], module)
            total[result] = total.get(result, 0) + 1
            outcome = result if status == "FINISHED" else status + "/" + result
            found = [] if outcome == "PASSED" else problems(test)
            ok = check(expected.get(test_name, {}), outcome, found)
            print("%s %-60s %s" % ("ok  " if ok else "FAIL", test_name, outcome), flush=True)
            if not ok:
                unexpected.append(test_name)
                for _, line in found:
                    print("       " + line, flush=True)
        if ran:
            export_logs(plan["id"], name)
    print("== " + ", ".join("%s %d" % item for item in sorted(total.items())))
    if unexpected:
        print("Not as expected: " + ", ".join(unexpected))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
