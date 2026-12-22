// A relying party written with openid-client, for the client tests of Tugra
// (scripts/clients/libraries.py starts it and plays the browser). It prints
// "AUTH <url>" and reads "CALLBACK <url>" for the sign-in, prints "LOGOUT <url>"
// for the sign-out, and prints "ok <step>" for each check that passes. Any
// failure is a message on stderr and exit status 1.
//
// Environment: ISSUER, CLIENT_ID, CLIENT_SECRET (empty for a public client),
// AUTH_STYLE (basic, post or none), REDIRECT_URI, POST_LOGOUT_URI.
import * as client from "openid-client";
import readline from "node:readline";

const ok = (step) => console.log("ok", step);
const fail = (message) => {
  throw new Error(message);
};

const lines = readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]();

async function main() {
  const { ISSUER, CLIENT_ID, CLIENT_SECRET, AUTH_STYLE, REDIRECT_URI, POST_LOGOUT_URI } = process.env;
  const auth =
    AUTH_STYLE === "none"
      ? client.None()
      : AUTH_STYLE === "post"
        ? client.ClientSecretPost(CLIENT_SECRET)
        : client.ClientSecretBasic(CLIENT_SECRET);
  const config = await client.discovery(new URL(ISSUER), CLIENT_ID, undefined, auth, {
    execute: [client.allowInsecureRequests],
  });
  const meta = config.serverMetadata();
  if (!meta.end_session_endpoint || !meta.revocation_endpoint || !meta.code_challenge_methods_supported?.includes("S256")) {
    fail("discovery lacks an endpoint: " + JSON.stringify(meta));
  }
  ok("discovery");

  const verifier = client.randomPKCECodeVerifier();
  const state = client.randomState();
  const nonce = client.randomNonce();
  const authUrl = client.buildAuthorizationUrl(config, {
    redirect_uri: REDIRECT_URI,
    scope: "openid profile email offline_access",
    code_challenge: await client.calculatePKCECodeChallenge(verifier),
    code_challenge_method: "S256",
    state,
    nonce,
  });
  console.log("AUTH", authUrl.href);
  const { value } = await lines.next();
  const callback = new URL(value.replace(/^CALLBACK /, "").trim());
  ok("authorization response");

  const tokens = await client.authorizationCodeGrant(
    config,
    callback,
    { pkceCodeVerifier: verifier, expectedState: state, expectedNonce: nonce, idTokenExpected: true },
  );
  const claims = tokens.claims();
  if (claims.preferred_username !== "alice" || claims.email !== "alice@example.com" || claims.name !== "Alice" || !claims.roles?.includes("lib-admin")) {
    fail("claims of the ID token: " + JSON.stringify(claims));
  }
  if (!tokens.refresh_token) fail("no refresh token");
  ok("code exchange with PKCE, ID token, nonce and claims");

  const info = await client.fetchUserInfo(config, tokens.access_token, claims.sub);
  if (info.sub !== claims.sub || info.email !== claims.email || !info.roles?.includes("lib-admin")) {
    fail("userinfo: " + JSON.stringify(info));
  }
  ok("userinfo");

  const renewed = await client.refreshTokenGrant(config, tokens.refresh_token);
  if (!renewed.access_token || renewed.access_token === tokens.access_token || !renewed.refresh_token || renewed.refresh_token === tokens.refresh_token) {
    fail("refresh did not rotate the tokens");
  }
  await client.fetchUserInfo(config, renewed.access_token, claims.sub);
  ok("refresh with rotation");

  await client.tokenRevocation(config, renewed.refresh_token, { token_type_hint: "refresh_token" });
  try {
    await client.refreshTokenGrant(config, renewed.refresh_token);
    fail("a revoked refresh token still works");
  } catch (e) {
    if (!(e instanceof client.ResponseBodyError)) throw e;
  }
  ok("revocation");

  const out = client.buildEndSessionUrl(config, {
    id_token_hint: tokens.id_token,
    post_logout_redirect_uri: POST_LOGOUT_URI,
    state: "bye",
  });
  console.log("LOGOUT", out.href);
  ok("end session URL");
}

main().then(
  () => process.exit(0),
  (e) => {
    console.error("FAIL:", e?.stack ?? e);
    process.exit(1);
  },
);
