"""Stateful coverage of the management API (issue #262), loaded by schemathesis_hooks.py.

docs/openapi.json has no `links`, and a random request has no valid parent, so
most writes and deletes of an object ended in a 404 or a 400. Two things fix that:

1. `before_load_schema` adds OpenAPI links to the schema that Schemathesis
   loads (the file docs/openapi.json is not changed). A link says "the answer of
   this request names an object, and these requests work on that object", so
   the stateful phase creates a user, a client, a role or a permission and then
   reads, changes and deletes the object it made, and sets up a singleton
   (LDAP, SMTP, SMS, a social provider) before it reads, tests and removes it.
   The links come from the paths of the document, so a new endpoint below a
   user or a client is covered without a change here.
2. `before_call` (through `prepare`) gives a request a valid parent. For about
   40 % of the requests whose path names a user, a client, a role or a
   permission, it makes a new one through the API and puts its name into the
   path, so a write or a delete reaches the code behind the lookup instead of the
   404, whatever the order that the stateful phase chose. It also replaces about
   half of the positive bodies of the operations in VALID_BODIES with a body that
   passes the rules a schema cannot say (the settings of a client depend on each
   other, a bind DN is a DN, a phone number has a country code). Without that
   the write is refused with 400 and the link after it is never followed.

The tenant stays the fixed `scan` (scripts/dast/schemathesis.toml): every link
passes `$request.path.tenant` on, and the chain of POST /tenants stays as it was.
"""

import os
import random
import re
import string
import threading
import time

import requests

import schemathesis

PARAM = re.compile(r"\{([a-z]+)\}")


def _params(path):
    return set(PARAM.findall(path))


def _success(op):
    """The first 2xx response object of an operation, or None."""
    for code, response in op.get("responses", {}).items():
        if str(code).startswith("2"):
            return response
    return None


def _ops(paths):
    for path, item in paths.items():
        for method, op in item.items():
            if method in ("get", "put", "post", "delete") and isinstance(op, dict):
                yield path, method, op


# The operations that make an object and name it in the answer: the path of the
# collection, and where the name of the new object is in the body. The path
# parameter that the object takes in the operations below it is `param`.
CREATORS = [
    ("/tenants/{tenant}/users", "user", "/id"),
    ("/tenants/{tenant}/clients", "client", "/id"),
    ("/tenants/{tenant}/saml-clients", "client", "/id"),
    ("/tenants/{tenant}/roles", "role", "/id"),
    ("/tenants/{tenant}/permissions", "permission", "/name"),
]

# POST /tenants/{tenant}/clients/{client}/secrets answers with the slot of the
# secret, which names the secret in the operations below it.
SLOT = ("/tenants/{tenant}/clients/{client}/secrets", "slot", "/slot")


def _link(target, expressions):
    return {"operationId": target["operationId"], "parameters": expressions}


def _add(response, name, link):
    response.setdefault("links", {})[name] = link


def add_links(raw):
    """Add the links to a loaded OpenAPI document (a dict) and return how many."""
    paths = raw["paths"]
    count = 0
    for base, param, pointer in CREATORS:
        post = paths.get(base, {}).get("post")
        response = _success(post) if post else None
        if response is None:
            continue
        # The operations of the object itself and below it that need no other id.
        for path, method, op in _ops(paths):
            if not path.startswith(base + "/{" + param + "}") or _params(path) - {"tenant", param}:
                continue
            expr = {"tenant": "$request.path.tenant", param: "$response.body#" + pointer}
            _add(response, method + "-" + op["operationId"], _link(op, expr))
            count += 1
    # The secrets of a client: the client of the path and the slot of the answer.
    base, param, pointer = SLOT
    post = paths.get(base, {}).get("post")
    response = _success(post) if post else None
    if response is not None:
        for path, method, op in _ops(paths):
            if path.startswith(base + "/{slot}") and _params(path) <= {"tenant", "client", "slot"}:
                expr = {"tenant": "$request.path.tenant", "client": "$request.path.client", "slot": "$response.body" + "#" + pointer}
                _add(response, method + "-" + op["operationId"], _link(op, expr))
                count += 1
    # A singleton is made by PUT and then read, tested and removed on the same
    # path (LDAP, SMTP, SMS, a social provider) or by a path below it. The
    # answer of the PUT does not name anything, so the parameters are those of
    # the request.
    for path, method, op in list(_ops(paths)):
        if method != "put" or _success(op) is None or "{user}" in path or "{client}" in path or "{role}" in path:
            continue
        for other, other_method, target in _ops(paths):
            if (other, other_method) == (path, method) or not (other == path or other.startswith(path + "/")):
                continue
            if not _params(other) <= _params(path):
                continue
            expr = {name: "$request.path." + name for name in _params(other)}
            _add(_success(op), other_method + "-" + target["operationId"], _link(target, expr))
            count += 1
    return count


@schemathesis.hook
def before_load_schema(context, raw_schema):
    add_links(raw_schema)


def _suffix():
    return "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


def _saml_by_hand():
    """A SAML client by hand: metadata and by-hand fields are not mixed, which a schema cannot say."""
    acs = "https://app.example.com/acs/" + _suffix()
    return {"name": "Stateful", "entity_id": "urn:stateful:" + _suffix(), "acs_urls": [acs], "default_acs": acs}


# Bodies that pass the rules which the schema cannot say. A function, so that
# the names are new for each call. Checked against the API by
# `scripts/dast/schemathesis.sh --phases stateful` (no 400 for these).
VALID_BODIES = {
    "PUT /tenants/{tenant}/ldap": lambda: {
        "url": "ldap://example.com",  # a public host: the allow list of outgoing connections refuses the loopback
        "bind_dn": "cn=reader,dc=example,dc=com",
        "bind_password": "pw-" + _suffix(),
        "user_base": "ou=people,dc=example,dc=com",
        "user_filter": "(&(objectClass=person)(uid={login}))",
        "enabled": random.choice([True, False]),
    },
    "PUT /tenants/{tenant}/smtp": lambda: {
        "host": "127.0.0.1",
        "port": 9,
        "security": random.choice(["starttls", "tls"]),
        "from": "tugra@example.com",
    },
    "PUT /tenants/{tenant}/settings": lambda: {
        "refresh_idle_seconds": 3600,
        "refresh_max_seconds": 7200,
        "token_metadata_claims": [],
        "locked": False,
    },
    "PUT /tenants/{tenant}/sms": lambda: {"webhook_url": "https://sms.example.com/" + _suffix(), "secret": "s" * 32},
    "PUT /tenants/{tenant}/users/{user}/phone": lambda: {"phone_number": "+90 555 " + "".join(random.choices("0123456789", k=7))},
    "POST /tenants/{tenant}/clients": lambda: {"id": "c" + _suffix(), "name": "Stateful", "grants": ["client_credentials"]},
    "PUT /tenants/{tenant}/clients/{client}": lambda: {"name": "Stateful " + _suffix(), "grants": ["client_credentials"]},
    "POST /tenants/{tenant}/saml-clients": lambda: {"id": "s" + _suffix(), **_saml_by_hand()},
    "PUT /tenants/{tenant}/saml-clients/{client}": lambda: _saml_by_hand(),
    "POST /tenants/{tenant}/invitations": lambda: {"email": "inv-" + _suffix() + "@example.com", "roles": ["reader"]},
    "PUT /tenants/{tenant}/users/{user}": lambda: {"username": "u" + _suffix(), "email": "u" + _suffix() + "@example.com", "name": "Stateful"},
    "PUT /tenants/{tenant}/users/{user}/password": lambda: {"password": os.urandom(12).hex()},
    "POST /tenants/{tenant}/roles": lambda: {"id": "r" + _suffix(), "name": "Stateful"},
    "PUT /tenants/{tenant}/identity-providers/{provider}": lambda: {"client_id": "id-" + _suffix(), "client_secret": "s" * 24, "enabled": False},
}

# The paths that only a system tenant answers (the webhook of SMS is one of the
# installation, in the tenant `system`).
SYSTEM_ONLY = {"GET /tenants/{tenant}/sms", "PUT /tenants/{tenant}/sms", "DELETE /tenants/{tenant}/sms", "POST /tenants/{tenant}/sms/test"}

_lock = threading.Lock()
_token = {"value": None, "at": 0.0}


def _headers():
    with _lock:
        if _token["value"] is None or time.time() - _token["at"] > 120:
            answer = requests.post(
                os.environ["SCAN_TOKEN_URL"],
                auth=("dast", os.environ["DAST_SECRET"]),
                data={"grant_type": "client_credentials", "audience": "tugra"},
                timeout=30,
            )
            answer.raise_for_status()
            _token.update(value=answer.json()["access_token"], at=time.time())
        return {"Authorization": "Bearer " + _token["value"]}


_local = threading.local()


def _api(method, path, body=None):
    # One session for each thread: a new connection for every request used up
    # the local ports of the machine (seen once in 8 runs).
    session = getattr(_local, "session", None)
    if session is None:
        session = _local.session = requests.Session()
    url = os.environ["SCAN_TOKEN_URL"].replace("/system/oauth/token", "/api/v1") + path
    return session.request(method, url, json=body, headers=_headers(), timeout=30)


# What makes a new object for a path parameter: the path of the collection
# (below a tenant), the body, and the field of the answer that names it.
FRESH = {
    "user": ("/users", lambda: {"username": "u" + _suffix(), "email": "u" + _suffix() + "@example.com", "name": "Fresh", "password": os.urandom(12).hex()}, "id"),
    "client": ("/clients", lambda: {"id": "c" + _suffix(), "name": "Fresh", "grants": ["client_credentials"]}, "id"),
    "role": ("/roles", lambda: {"id": "r" + _suffix(), "name": "Fresh"}, "id"),
    "permission": ("/permissions", lambda: {"name": "fresh:" + _suffix()}, "name"),
}

# Tenants that the run makes for itself, because the tenant `scan` is defined by
# the configuration file: its settings are locked, and it has no SMTP server, so
# no invitation can be sent. Each has an SMTP server that nobody listens on (a
# message is queued, which is all that the API answers for).
POOL_SIZE = 4
_pool = []


def _tenant():
    """A tenant of the pool, made on the first calls; None if it cannot be made."""
    with _lock:
        if len(_pool) >= POOL_SIZE:
            return random.choice(_pool)
    name = "st" + _suffix()
    try:
        made = _api("POST", "/tenants", {"id": name, "name": "Stateful"})
        smtp = _api("PUT", "/tenants/" + name + "/smtp", {"host": "127.0.0.1", "port": 9, "security": "starttls", "from": "tugra@example.com"})
    except requests.RequestException:
        return None
    if made.status_code != 201 or smtp.status_code != 200:
        return None
    with _lock:
        _pool.append(name)
    return name


def _fresh(kind, tenant):
    path, body, field = FRESH[kind]
    try:
        answer = _api("POST", "/tenants/" + tenant + path, body())
        if answer.status_code == 201:
            return answer.json()[field]
    except (requests.RequestException, ValueError, KeyError):
        pass
    return None  # the request keeps the value that was generated


def _invited(tenant):
    """The id of a user that was invited just now (the path /invitations/{user})."""
    email = "inv-" + _suffix() + "@example.com"
    try:
        if _api("POST", "/tenants/" + tenant + "/invitations", {"email": email, "roles": ["reader"]}).status_code != 204:
            return None
        found = _api("GET", "/tenants/" + tenant + "/users?q=" + email).json()["items"]
        return found[0]["id"] if found else None
    except (requests.RequestException, ValueError, KeyError):
        return None


def _mutated(case):
    """The name of the path parameter that a negative case made invalid, or None."""
    phase = getattr(getattr(case, "meta", None), "phase", None)
    data = getattr(phase, "data", None)
    if isinstance(data, dict):
        name, where = data.get("parameter"), data.get("parameter_location")
    else:
        name, where = getattr(data, "parameter", None), getattr(data, "parameter_location", None)
    return name if str(getattr(where, "value", where)) == "path" else None


def prepare(case):
    """Called by before_call of schemathesis_hooks.py for every request."""
    label = case.operation.label
    positive = case.meta is not None and case.meta.generation.mode.is_positive
    params = case.path_parameters
    if params is not None:
        mutated = _mutated(case)
        if "tenant" in params and "tenant" != mutated and label not in SYSTEM_ONLY and random.random() < 0.3:
            params["tenant"] = _tenant() or params["tenant"]
        tenant = params.get("tenant")
        if tenant in _pool and label.endswith("/invitations/{user}") and mutated != "user" and random.random() < 0.7:
            params["user"] = _invited(tenant) or params["user"]
        elif tenant == "scan" or tenant in _pool:
            for kind in FRESH:
                if kind in params and kind != mutated and random.random() < 0.4:
                    params[kind] = _fresh(kind, tenant) or params[kind]
        if label in SYSTEM_ONLY and random.random() < 0.5:
            params["tenant"] = "system"
        if positive and label == "PUT /tenants/{tenant}/identity-providers/{provider}":
            params["provider"] = "google"  # Apple needs a key that parses
    if positive and label in VALID_BODIES and random.random() < 0.5:
        case.body = VALID_BODIES[label]()
