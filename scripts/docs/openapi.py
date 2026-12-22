#!/usr/bin/env python3
"""Checks docs/openapi.json against itself and against a running instance.

1. The document is a valid OpenAPI 3.0 document.
2. Every `example` and `examples` value in it validates against the schema next
   to it. (There are none today; the check is there for the first one.)
3. A run through the management API of a fresh instance: each request that it
   sends validates against the request body schema, each answer has a status
   that the document lists for that operation, and its body validates against
   the schema of that status. The documentation is a contract, and this is
   the check that the server keeps it.

  scripts/docs/openapi.py http://127.0.0.1:8080 provisioner SECRET

The client must be a system client with `management_api: true` and the grant
`client_credentials` (scripts/docs/openapi.sh starts an instance for it).
"""

from __future__ import annotations

import base64
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from openapi_schema_validator import OAS30Validator
from openapi_spec_validator import validate
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parents[2]
SPEC = json.loads((ROOT / "docs/openapi.json").read_text())
# The document is one resource, so that "#/components/..." in a schema resolves.
REGISTRY = Registry().with_resource("urn:spec", Resource.from_contents(SPEC, default_specification=DRAFT202012))

failures: list[str] = []


def fail(msg: str) -> None:
    failures.append(msg)
    print(f"FAIL {msg}", file=sys.stderr)


def resolve(node):
    """Follows a $ref of the document to its target."""
    while isinstance(node, dict) and "$ref" in node:
        target = SPEC
        for part in node["$ref"].removeprefix("#/").split("/"):
            target = target[part]
        node = target
    return node


def check_schema(schema: dict, value, where: str) -> None:
    # The $refs inside the schema are relative to the document: wrap them.
    wrapped = {"$ref": "urn:spec#" + schema["$ref"].removeprefix("#")} if "$ref" in schema else schema
    for err in sorted(OAS30Validator(wrapped, registry=REGISTRY).iter_errors(value), key=lambda e: list(e.path)):
        fail(f"{where}: {'/'.join(str(p) for p in err.path) or '(body)'}: {err.message[:200]}")


def examples_in(node, where=""):
    if isinstance(node, dict):
        schema = node.get("schema")
        for key in ("example", "examples"):
            if key in node and isinstance(schema, dict):
                values = [node["example"]] if key == "example" else [v.get("value") for v in node["examples"].values()]
                for v in values:
                    yield where, schema, v
        for k, v in node.items():
            yield from examples_in(v, f"{where}/{k}")
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from examples_in(v, f"{where}[{i}]")


def static_checks() -> None:
    validate(SPEC)
    n = 0
    for where, schema, value in examples_in(SPEC):
        n += 1
        check_schema(schema, value, f"example at {where}")
    print(f"the document is valid OpenAPI; {n} examples checked")


class Client:
    def __init__(self, base: str, token: str):
        self.base, self.token, self.log = base, token, []

    def call(self, method: str, template: str, params: dict[str, str] | None = None, body=None, want: int | None = None, query: str = ""):
        params = params or {}
        path = template.format(**params)
        op = SPEC["paths"][template][method.lower()]
        data = None
        headers = {"Authorization": f"Bearer {self.token}"}
        if body is not None:
            rb = resolve(op["requestBody"])["content"]["application/json"]["schema"]
            check_schema(rb, body, f"request {method} {template}")
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.base}/api/v1{path}{query}", data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        decl = op["responses"].get(str(status))
        if decl is None:
            fail(f"{method} {template}: status {status} is not in the document ({list(op['responses'])}): {raw[:200]!r}")
        elif raw:
            content = resolve(decl).get("content", {}).get("application/json")
            if content is None:
                fail(f"{method} {template}: status {status} has a body but the document lists none")
            else:
                check_schema(content["schema"], json.loads(raw), f"response {status} of {method} {template}")
        elif "content" in resolve(decl or {}):
            fail(f"{method} {template}: status {status} has no body but the document lists one")
        if want is not None and status != want:
            fail(f"{method} {template}: status {status}, wanted {want}: {raw[:200]!r}")
        self.log.append((method, template, status))
        return status, (json.loads(raw) if raw else None)


def live_checks(base: str, client_id: str, secret: str) -> None:
    # The checks write to the server, so they talk only to an instance on this machine.
    if urllib.parse.urlparse(base).hostname not in ("127.0.0.1", "localhost", "::1"):
        fail(f"the server must be on this machine, not {base}")
        return
    auth = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    req = urllib.request.Request(
        f"{base}/system/oauth/token",
        data=b"grant_type=client_credentials&audience=tugra",
        headers={"Authorization": f"Basic {auth}", "Content-Type": "application/x-www-form-urlencoded"},
    )
    token = json.load(urllib.request.urlopen(req))["access_token"]
    c = Client(base, token)
    t = {"tenant": "docs"}

    c.call("GET", "/me", want=200)
    c.call("POST", "/tenants", body={"id": "docs", "name": "Docs"}, want=201)
    c.call("POST", "/tenants", body={"id": "docs", "name": "Docs"}, want=409)
    c.call("GET", "/tenants", want=200)
    c.call("GET", "/tenants/{tenant}", t, want=200)
    c.call("GET", "/tenants/{tenant}", {"tenant": "nope"}, want=404)

    c.call("POST", "/tenants/{tenant}/permissions", t, {"name": "invoice:read"}, want=201)
    c.call("GET", "/tenants/{tenant}/permissions", t, want=200)
    c.call("POST", "/tenants/{tenant}/roles", t, {"id": "accountant", "name": "Accountant", "permissions": ["invoice:read"]}, want=201)
    c.call("GET", "/tenants/{tenant}/roles", t, want=200)
    r = {**t, "role": "accountant"}
    c.call("GET", "/tenants/{tenant}/roles/{role}", r, want=200)
    c.call("PUT", "/tenants/{tenant}/roles/{role}", r, {"name": "Accountants", "permissions": ["invoice:read"]}, want=200)

    s, user = c.call("POST", "/tenants/{tenant}/users", t, {"email": "ada@docs.test", "name": "Ada", "password": "correct horse battery"}, want=201)  # NOSONAR a test value for a throwaway instance
    u = {**t, "user": user["id"]}
    c.call("GET", "/tenants/{tenant}/users", t, want=200)
    c.call("GET", "/tenants/{tenant}/users/{user}", u, want=200)
    c.call("PUT", "/tenants/{tenant}/users/{user}", u, {"email": "ada@docs.test", "name": "Ada L."}, want=200)
    c.call("PUT", "/tenants/{tenant}/users/{user}/roles/{role}", {**u, "role": "accountant"}, want=204)
    c.call("DELETE", "/tenants/{tenant}/users/{user}/roles/{role}", {**u, "role": "accountant"}, want=204)
    c.call("PUT", "/tenants/{tenant}/users/{user}/password", u, {"password": "another correct horse"}, want=204)  # NOSONAR a test value for a throwaway instance
    c.call("PUT", "/tenants/{tenant}/users/{user}/state", u, {"state": "suspended"}, want=204)
    c.call("PUT", "/tenants/{tenant}/users/{user}/state", u, {"state": "active"}, want=204)
    c.call("GET", "/tenants/{tenant}/users/{user}/sessions", u, want=200)
    c.call("DELETE", "/tenants/{tenant}/users/{user}/sessions", u, want=204)
    c.call("GET", "/tenants/{tenant}/invitations", t, want=200)

    c.call("POST", "/tenants/{tenant}/clients", t, {"id": "backend", "name": "Backend", "grants": ["direct_sign_in"]}, want=201)
    k = {**t, "client": "backend"}
    c.call("GET", "/tenants/{tenant}/clients", t, want=200)
    c.call("GET", "/tenants/{tenant}/clients/{client}", k, want=200)
    s, sec = c.call("POST", "/tenants/{tenant}/clients/{client}/secrets", k, want=201)
    c.call("DELETE", "/tenants/{tenant}/clients/{client}/secrets/{slot}", {**k, "slot": str(sec["slot"])}, want=204)

    c.call("GET", "/tenants/{tenant}/settings", t, want=200)
    c.call("GET", "/tenants/{tenant}/smtp", t)
    c.call("GET", "/tenants/{tenant}/audit-events", t, want=200)
    c.call("POST", "/tenants/{tenant}/signing-keys/rotate", t, want=204)

    c.call("DELETE", "/tenants/{tenant}/clients/{client}", k, want=204)
    c.call("DELETE", "/tenants/{tenant}/users/{user}", u, want=204)
    c.call("DELETE", "/tenants/{tenant}/roles/{role}", r, want=204)
    c.call("DELETE", "/tenants/{tenant}/permissions/{permission}", {**t, "permission": "invoice:read"}, want=204)
    covered = sorted({(m, p) for m, p, _ in c.log})
    total = sum(1 for ops in SPEC["paths"].values() for m in ops if m != "parameters")
    print(f"{len(c.log)} calls, {len(covered)} of {total} operations")


def main() -> int:
    static_checks()
    if len(sys.argv) == 4:
        live_checks(*sys.argv[1:])
    elif len(sys.argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    if failures:
        print(f"{len(failures)} problems", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
