"""Hooks of the Schemathesis run (scripts/dast/schemathesis.sh).

Signs every request with a token of the system client `dast`, and asks for a new
one often enough that a run longer than the lifetime of a token keeps working.
The secret is read from the environment of the run.
"""

import os
import random

import requests
import schemathesis


@schemathesis.auth(refresh_interval=120)
class SystemToken:
    def get(self, case, ctx):
        answer = requests.post(
            os.environ["SCAN_TOKEN_URL"],
            auth=("dast", os.environ["DAST_SECRET"]),
            data={"grant_type": "client_credentials", "audience": "tugra"},
            timeout=30,
        )
        answer.raise_for_status()
        return answer.json()["access_token"]

    def set(self, case, data, ctx):
        case.headers = case.headers or {}
        case.headers["Authorization"] = "Bearer " + data


# The path parameters are random, so most requests would end in a 404. Half of
# them name what scripts/dast/up.sh and tugra.yaml made: the user ada, the role
# reader and the client web (the last two belong to the configuration file, so
# a change of them is refused with 409, which is a path worth testing too).
KNOWN = {"user": os.environ.get("ADA_ID"), "role": "reader", "client": "web"}


@schemathesis.hook
def before_call(context, case, **kwargs):
    for name, value in KNOWN.items():
        if value and case.path_parameters and name in case.path_parameters and random.random() < 0.5:
            case.path_parameters[name] = value


# The check "positive_data_acceptance" of Schemathesis, with a list of the
# operations that refuse some requests which the schema allows. A request that
# is valid by docs/openapi.json must not be answered with 400 invalid_request;
# these operations hold rules that a schema cannot say, and each entry gives
# the reason. The built-in check cannot be switched off for one operation, so
# scripts/dast/schemathesis.sh excludes it and this one takes its place.
# Reviewed 2026-12-22, issue #261.
SCHEMA_CANNOT_SAY = {
    "GET /tenants/{tenant}/audit-events": "from has to be before to: two parameters depend on each other",
    "POST /tenants/{tenant}/clients": "the settings of a client depend on each other (scopes need openid and the right grants, a public client has only some grants, login_url and login_client come together, a login_client is another client)",
    "PUT /tenants/{tenant}/clients/{client}": "the same rules between the settings of a client",
    "POST /tenants/{tenant}/users": "the metadata of a user is at most 16384 bytes of JSON, which a schema cannot say",
    "PUT /tenants/{tenant}/users/{user}": "the same size limit for the metadata",
    "POST /tenants/{tenant}/invitations": "the roles of an invitation have to exist in the tenant, which no schema knows",
    "PUT /tenants/{tenant}/settings": "the idle lifetimes may not be longer than the maximum ones: two fields depend on each other",
    "PUT /tenants/{tenant}/smtp": "a password needs a username, and only the system takes allowed_sender_domains",
}


@schemathesis.check
def valid_data_accepted(ctx, response, case):
    meta = case.meta
    if meta is None or not meta.generation.mode.is_positive:
        return None
    if response.status_code != 400 or case.operation.label in SCHEMA_CANNOT_SAY:
        return None
    raise AssertionError(
        "Valid data should have been accepted: the schema allows this request and the API answers 400 ("
        + response.text[:200]
        + ")"
    )
