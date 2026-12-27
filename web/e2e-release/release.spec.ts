// What a user does first with a published release: the administrator signs in
// to the panel, and an ordinary OpenID Connect client (authorization code with
// PKCE, a public client) signs a user in and checks the ID token. Nothing here
// is Tugra code: the client uses only fetch and node:crypto, as a relying
// party of any language would, so a published image that works for the panel
// but breaks the standard flow is noticed.

import { expect, test } from "@playwright/test";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";

function need(name: string): string {
  const value = process.env[name];
  if (value === undefined || value === "") throw new Error(`${name} is not set`);
  return value;
}

const origin = need("TUGRA_VERIFY_ORIGIN");
const tenant = need("TUGRA_VERIFY_TENANT");
const clientId = need("TUGRA_VERIFY_CLIENT");
const issuer = `${origin}/t/${tenant}`;

test("the administrator signs in to the panel and signs out", async ({ page }) => {
  await page.goto("/admin/");
  await page.getByLabel("Email or username").fill(need("TUGRA_VERIFY_ADMIN"));
  await page.getByLabel("Password").fill(need("TUGRA_VERIFY_ADMIN_PASSWORD"));
  await page.getByRole("button", { name: "Sign in" }).click();
  const menu = page.getByRole("navigation", { name: "Main" });
  await expect(menu).toBeVisible();
  await expect(page.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  // Without a session the panel moves the browser to the sign-in page by itself, which can
  // interrupt a goto that waits for "load": wait only for the first response, then look.
  await page.goto("/admin/users", { waitUntil: "commit" });
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  await expect(menu).toHaveCount(0);
});

type Jwk = JsonWebKey & { kid?: string; alg?: string };

/** The signature of a compact JWS with a key of the set, for the algorithms that Tugra may use. */
function verifySignature(token: string, keys: Jwk[]): Record<string, unknown> {
  const [h, p, s] = token.split(".");
  expect(s, "the ID token has three parts").toBeTruthy();
  const header = JSON.parse(Buffer.from(h!, "base64url").toString()) as { kid?: string; alg: string };
  const jwk = keys.find((k) => k.kid === header.kid);
  expect(jwk, `the key set has the key ${header.kid ?? "(none)"} of the ID token`).toBeDefined();
  const key = createPublicKey({ key: jwk!, format: "jwk" });
  const data = Buffer.from(`${h}.${p}`);
  const signature = Buffer.from(s!, "base64url");
  let ok: boolean;
  switch (header.alg) {
    case "RS256":
      ok = verify("sha256", data, key, signature);
      break;
    case "ES256":
      ok = verify("sha256", data, { key, dsaEncoding: "ieee-p1363" }, signature);
      break;
    case "EdDSA":
      ok = verify(null, data, key, signature);
      break;
    default:
      throw new Error(`the ID token uses the algorithm ${header.alg}, which this test does not know`);
  }
  expect(ok, "the signature of the ID token is valid").toBe(true);
  return JSON.parse(Buffer.from(p!, "base64url").toString()) as Record<string, unknown>;
}

test("a plain OpenID Connect client signs a user in with the authorization code and PKCE", async ({ page, request }) => {
  const discovery = (await (await request.get(`${issuer}/.well-known/openid-configuration`)).json()) as Record<string, string>;
  expect(discovery.issuer).toBe(issuer);
  const jwks = (await (await request.get(discovery.jwks_uri!)).json()) as { keys: Jwk[] };
  expect(jwks.keys.length).toBeGreaterThan(0);

  const verifier = randomBytes(48).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const state = randomBytes(12).toString("base64url");
  const nonce = randomBytes(12).toString("base64url");
  const redirect = `${origin}/cb`;
  const params = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirect,
    scope: "openid profile email",
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: "S256",
  });
  await page.goto(`${discovery.authorization_endpoint}?${params}`);
  await page.getByLabel(/email or username/i).fill(need("TUGRA_VERIFY_USER"));
  await page.getByLabel(/password/i).fill(need("TUGRA_VERIFY_USER_PASSWORD"));
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.waitForURL(/\/cb\?/);
  const back = new URL(page.url());
  expect(back.searchParams.get("state")).toBe(state);
  const code = back.searchParams.get("code");
  expect(code, "the redirect carries a code").toBeTruthy();

  const tokens = await request.post(discovery.token_endpoint!, {
    form: { grant_type: "authorization_code", code: code!, redirect_uri: redirect, code_verifier: verifier, client_id: clientId },
  });
  expect(tokens.status()).toBe(200);
  expect(tokens.headers()["cache-control"]).toContain("no-store");
  const body = (await tokens.json()) as { access_token: string; id_token: string; token_type: string };
  expect(body.token_type.toLowerCase()).toBe("bearer");

  const claims = verifySignature(body.id_token, jwks.keys);
  expect(claims.iss).toBe(issuer);
  // `aud` is a string or a list (RFC 7519).
  expect([claims.aud].flat()).toContain(clientId);
  expect(claims.nonce).toBe(nonce);
  expect(Number(claims.exp)).toBeGreaterThan(Date.now() / 1000);

  const info = await request.get(discovery.userinfo_endpoint!, { headers: { Authorization: `Bearer ${body.access_token}` } });
  expect(info.status()).toBe(200);
  const user = (await info.json()) as { sub: string; email?: string };
  expect(user.sub).toBe(claims.sub);

  // The code works once.
  const again = await request.post(discovery.token_endpoint!, {
    form: { grant_type: "authorization_code", code: code!, redirect_uri: redirect, code_verifier: verifier, client_id: clientId },
  });
  expect(again.status()).toBe(400);
});
