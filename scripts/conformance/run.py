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
PLANS = [
    ("oidcc-config-certification-test-plan", {}),
    ("oidcc-basic-certification-test-plan", {"server_metadata": "discovery", "client_registration": "static_client"}),
]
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


def configuration(login, password):
    def client(name, variable):
        return {"client_id": name, "client_secret": os.environ[variable]}

    return {
        "alias": "tugra",
        "description": "Tugra, local run",
        "server": {"discoveryUrl": ISSUER + "/.well-known/openid-configuration"},
        "client": client("one", "CLIENT_ONE_SECRET"),
        "client2": client("two", "CLIENT_TWO_SECRET"),
        "client_secret_post": client("post", "CLIENT_POST_SECRET"),
        "browser": browser(login, password),
        "override": {
            module: {"browser": browser(login, password, error_page=True)}
            for module in ("oidcc-ensure-registered-redirect-uri", "oidcc-ensure-request-object-with-redirect-uri")
        },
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


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "expected.json")) as f:
        expected = json.load(f)
    wait_for_suite()
    config = configuration(*create_user())
    only = set(sys.argv[1:])
    unexpected, total = [], {}
    for name, variant in PLANS:
        params = {"planName": name}
        if variant:
            params["variant"] = json.dumps(variant)
        plan = api("POST", "api/plan", params, config)
        print("== %s (%d tests)" % (name, len(plan["modules"])), flush=True)
        for module in plan["modules"]:
            test_name = module["testModule"]
            if only and test_name not in only:
                continue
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
    print("== " + ", ".join("%s %d" % item for item in sorted(total.items())))
    if unexpected:
        print("Not as expected: " + ", ".join(unexpected))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
