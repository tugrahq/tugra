"""Hooks of the Schemathesis run (scripts/dast/schemathesis.sh).

Signs every request with a token of the system client `dast`, and asks for a new
one often enough that a run longer than the lifetime of a token keeps working.
The secret is read from the environment of the run.
"""

import os
import random

import requests
import schemathesis
from schemathesis.specs.openapi.checks import negative_data_rejection

import schemathesis_stateful  # registers its own hooks: the links and the valid bodies (issue #262)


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
    schemathesis_stateful.prepare(case)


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
    "PUT /tenants/{tenant}/identity-providers/{provider}": "a new client id needs its secret, Google takes no team id and no key, Apple needs a team id, a key id and a key that parses, the roles of default_roles have to exist in the tenant, and the system realm has no providers",
    # Added 2026-12-25, issues #262 and #391: operations that came after the review above.
    "POST /tenants/{tenant}/saml-clients": "metadata_url or metadata_xml excludes entity_id, acs_urls, default_acs and certificates (two sources that are not mixed), default_acs has to be one of acs_urls, a certificate has to parse as an X.509 certificate (the schema has only its characters), require_signed_requests needs a certificate, and the roles have to be role ids that fit",
    "PUT /tenants/{tenant}/saml-clients/{client}": "the same rules between the fields of a SAML client",
    "POST /tenants/{tenant}/saml-signing-keys/activate": "a prepared key may be activated only after its publish days have passed, which depends on the time and on the state of the tenant and not on the request (it has no body)",
    "PUT /tenants/{tenant}/ldap": "a bind DN has to be a distinguished name, and the filter and the base have to parse",
    "POST /tenants/{tenant}/clients/{client}/secrets": "a public client has no secrets, which depends on the client and not on the request",
    "PUT /tenants/{tenant}/clients/{client}/roles/{role}": "a public client has no roles, which depends on the client and not on the request",
    "PUT /tenants/{tenant}/sms": "a secret is required when there are no settings yet, and the webhook must be https with no user name",
    "POST /tenants/{tenant}/sms/test": "the number needs its country code, which the pattern of characters does not say",
    "PUT /tenants/{tenant}/users/{user}/phone": "a phone number needs its country code (a leading + or 00) and 7 to 15 digits, which the pattern of characters does not say",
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


# The check "negative_data_rejection" of Schemathesis, except for the deletion
# of a permission. The name goes into the path. The stateful phase takes the
# name of the permission that it just made from the answer and writes it into
# the path, with a ":" as %3A. In a case that it meant as invalid for another
# reason it then compares that encoded text with the pattern of the name, sees a
# violation (the pattern has no "%"), and calls the 204 of a correct deletion a
# request that was accepted although it is invalid. The request is valid: the
# server decodes the path first, and the name is allowed. Found by the nightly
# of 2026-12-22 (case nszM6q), and reproduced with
# `--phases stateful --include-path-regex /permissions` on five of six seeds.
# The refusal of an invalid name is still asserted where nothing is encoded: the
# creation of a permission, which has the same pattern in its body, and
# internal/api/rules_test.go. The built-in check cannot be switched off for one
# operation (not by the configuration file either, because `--checks all` of
# scripts/dast/schemathesis.sh names it), so it is excluded there and this one
# takes its place. Reviewed 2026-12-23.
ENCODED_NAME = {"DELETE /tenants/{tenant}/permissions/{permission}"}


def _mutated_path_tenant(case):
    """True if the negative case made the path parameter `tenant` invalid."""
    phase = getattr(getattr(case, "meta", None), "phase", None)
    data = getattr(phase, "data", None)
    if isinstance(data, dict):
        name, where = data.get("parameter"), data.get("parameter_location")
    else:
        name, where = getattr(data, "parameter", None), getattr(data, "parameter_location", None)
    return name == "tenant" and str(getattr(where, "value", where)) == "path"


ZERO_IS_DEFAULT = ("expires_in_seconds", "invitation_ttl_seconds", "sso_idle_seconds", "sso_max_seconds")


def _only_zero_integer(case):
    """True if the body of the negative case holds the integer 0 in a field that reads 0 as "the default".

    Schemathesis calls that 0 "Incorrect type" when its type mutation picked
    it, although 0 is an integer (invitation_ttl_seconds, sso_idle_seconds and
    sso_max_seconds of PUT .../settings, expires_in_seconds of POST .../invitations; the server answers 2xx for the
    value, as the document of both fields says: none means the default).
    Any other mutation is still checked. Reviewed 2026-12-25, issue #391.
    """
    body = case.body if isinstance(case.body, dict) else {}
    phase = getattr(getattr(case, "meta", None), "phase", None)
    data = getattr(phase, "data", None)
    mutations = getattr(data, "mutations", None) or ()
    fields = [m.path[0] if getattr(m, "path", None) else None for m in mutations]
    # The coverage phase has no list of mutations: it names one location, such
    # as /properties/invitation_ttl_seconds/anyOf/1/type.
    location = str(getattr(data, "location", "") or "").split("/")
    if not fields and location[1:2] == ["properties"] and location[-1] == "type":
        fields = location[2:3]
    return bool(fields) and all(
        f in ZERO_IS_DEFAULT and type(body.get(f)) is int and body[f] == 0 for f in fields
    )


@schemathesis.check
def invalid_data_rejected(ctx, response, case):
    if case.operation.label in ENCODED_NAME:
        return None
    # scripts/dast/schemathesis.toml fixes the path parameter `tenant` to "scan",
    # so a case that made it invalid was sent with the valid value, and a 2xx
    # answer to it is correct. The invalid tenant ids are tested by
    # internal/api/api_test.go. Reviewed 2026-12-24, issue #317.
    if _mutated_path_tenant(case):
        return None
    if _only_zero_integer(case):
        return None
    return negative_data_rejection(ctx, response, case)
