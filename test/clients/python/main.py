"""A relying party written with Authlib, for the client tests of Tugra
(scripts/clients/libraries.py starts it and plays the browser). It prints
"AUTH <url>" and reads "CALLBACK <url>" for the sign-in, prints "LOGOUT <url>"
for the sign-out, and prints "ok <step>" for each check that passes. Any failure
is a message on stderr and exit status 1.

Environment: ISSUER, CLIENT_ID, CLIENT_SECRET (empty for a public client),
AUTH_STYLE (basic, post or none), REDIRECT_URI, POST_LOGOUT_URI.
"""

import os
import sys
import urllib.parse

import requests
from authlib.common.security import generate_token
from authlib.integrations.requests_client import OAuth2Session
from authlib.integrations.base_client import OAuthError
from authlib.jose import JsonWebKey, jwt
from authlib.oauth2.rfc7636 import create_s256_code_challenge


def ok(step):
    print("ok", step, flush=True)


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    issuer = os.environ["ISSUER"]
    style = os.environ["AUTH_STYLE"]
    redirect = os.environ["REDIRECT_URI"]
    method = {"basic": "client_secret_basic", "post": "client_secret_post", "none": "none"}[style]

    meta = requests.get(issuer + "/.well-known/openid-configuration", timeout=30).json()
    need(meta["issuer"] == issuer, "issuer of the discovery document: " + meta["issuer"])
    need(meta.get("end_session_endpoint") and meta.get("revocation_endpoint"), "discovery lacks an endpoint")
    need("S256" in meta["code_challenge_methods_supported"], "no S256 in discovery")
    ok("discovery")

    session = OAuth2Session(
        os.environ["CLIENT_ID"],
        os.environ.get("CLIENT_SECRET") or None,
        scope="openid profile email offline_access",
        redirect_uri=redirect,
        token_endpoint_auth_method=method,
    )
    verifier = generate_token(64)
    nonce = generate_token(24)
    auth_url, state = session.create_authorization_url(
        meta["authorization_endpoint"],
        code_verifier=verifier,
        code_challenge=create_s256_code_challenge(verifier),
        code_challenge_method="S256",
        nonce=nonce,
    )
    print("AUTH", auth_url, flush=True)
    callback = sys.stdin.readline().strip().removeprefix("CALLBACK ")
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(callback).query)
    need("error" not in query, "the authorization endpoint answered " + str(query.get("error")))
    need(query["state"] == [state], "state does not come back")
    ok("authorization response")

    token = session.fetch_token(meta["token_endpoint"], authorization_response=callback, code_verifier=verifier)
    keys = JsonWebKey.import_key_set(requests.get(meta["jwks_uri"], timeout=30).json())
    claims = jwt.decode(token["id_token"], keys)
    claims.validate()
    need(claims["iss"] == issuer, "iss: " + claims["iss"])
    need(os.environ["CLIENT_ID"] in (claims["aud"] if isinstance(claims["aud"], list) else [claims["aud"]]), "aud")
    need(claims["nonce"] == nonce, "nonce does not come back")
    need(
        (claims["preferred_username"], claims["email"], claims["name"]) == ("alice", "alice@example.com", "Alice")
        and "lib-admin" in claims["roles"],
        "claims of the ID token: " + str(dict(claims)),
    )
    need(token.get("refresh_token"), "no refresh token")
    ok("code exchange with PKCE, ID token, nonce and claims")

    info = session.get(meta["userinfo_endpoint"]).json()
    need(info["sub"] == claims["sub"] and info["email"] == claims["email"] and "lib-admin" in info["roles"], "userinfo: " + str(info))
    ok("userinfo")

    renewed = session.refresh_token(meta["token_endpoint"], refresh_token=token["refresh_token"])
    need(renewed["access_token"] != token["access_token"], "refresh did not renew the access token")
    need(renewed.get("refresh_token") and renewed["refresh_token"] != token["refresh_token"], "refresh did not rotate the refresh token")
    need(session.get(meta["userinfo_endpoint"]).status_code == 200, "userinfo after refresh")
    ok("refresh with rotation")

    response = session.revoke_token(meta["revocation_endpoint"], token=renewed["refresh_token"], token_type_hint="refresh_token")
    need(response.status_code == 200, "revocation: %d %s" % (response.status_code, response.text))
    try:
        session.refresh_token(meta["token_endpoint"], refresh_token=renewed["refresh_token"])
    except OAuthError as e:
        need(e.error == "invalid_grant", "a revoked refresh token answers " + e.error)
    else:
        raise AssertionError("a revoked refresh token still works")
    ok("revocation")

    query = urllib.parse.urlencode(
        {"id_token_hint": token["id_token"], "post_logout_redirect_uri": os.environ["POST_LOGOUT_URI"], "state": "bye"}
    )
    print("LOGOUT", meta["end_session_endpoint"] + "?" + query, flush=True)
    ok("end session URL")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # noqa: BLE001
        print("FAIL:", repr(e), file=sys.stderr)
        sys.exit(1)
