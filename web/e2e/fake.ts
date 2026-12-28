// The fake Google and Apple of the end-to-end run (internal/idp/idptest/cmd/fakeidp). The binary of
// the test is built with -tags fakeidp, which makes Tugra send people to this server and ask it for
// the tokens. The authorization page of the fake has two buttons, "Approve" and "Deny".

import { expect, type Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";

export const fakeOrigin = process.env.TUGRA_E2E_FAKEIDP ?? "http://127.0.0.1:18190";
const origin = process.env.TUGRA_E2E_ORIGIN ?? "http://localhost:18180";

/** The person who signs in at the fake. */
export interface Person {
  Subject: string;
  Email: string;
  Name?: string;
  EmailVerified: boolean;
  /** Apple only: the address is a relay address. */
  PrivateEmail?: boolean;
  /** Google only: the hd claim, the Workspace domain of the account. */
  HostedDomain?: string;
}

/** What the fake accepts as the credentials of the application at the provider. */
export interface Credentials {
  google: { client_id: string; client_secret: string };
  apple: { client_id: string; team_id: string; key_id: string; private_key: string };
}

export async function credentials(): Promise<Credentials> {
  const response = await fetch(`${fakeOrigin}/control`);
  expect(response.status, "the fake provider answers").toBe(200);
  return (await response.json()) as Credentials;
}

/** Tells the fake who signs in for a tenant, and which return addresses are registered. */
export async function control(body: { users?: Record<string, Person>; redirects?: string[] }): Promise<void> {
  const response = await fetch(`${fakeOrigin}/control`, { method: "POST", body: JSON.stringify(body) });
  expect(response.status, "the fake provider takes the setting").toBe(204);
}

/** The address that the owner registers at the provider for a tenant. */
export const callback = (tenant: string, provider: "google" | "apple") => `${origin}/t/${tenant}/login/social/${provider}/callback`;

/** Registers both return addresses of a tenant at the fake, as the owner does at Google and Apple. */
export async function register(tenant: string): Promise<void> {
  await control({ redirects: [callback(tenant, "google"), callback(tenant, "apple")] });
}

/** Sets who signs in with `provider` in `tenant`. Tests of other tenants are not touched. */
export async function person(tenant: string, provider: "google" | "apple", who: Person): Promise<void> {
  await control({ users: { [`${provider}/${tenant}`]: who } });
}

/** An authorization request of the public client `app`, with PKCE. `redirect` is a redirect URI of the client, `/cb` of Tugra if left out. */
export function authorization(tenant: string, extra: Record<string, string> = {}, redirect = `${origin}/cb`): { path: string; verifier: string } {
  const verifier = randomBytes(32).toString("base64url");
  const query = new URLSearchParams({
    response_type: "code",
    client_id: "app",
    redirect_uri: redirect,
    scope: "openid profile email",
    state: "st",
    nonce: "n-" + randomBytes(6).toString("hex"),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
    ...extra,
  });
  return { path: `/t/${tenant}/authorize?${query}`, verifier };
}

/** At the page of the fake: approves, as the person does at Google or Apple. */
export async function approve(page: Page): Promise<void> {
  await expect(page.getByRole("heading", { name: "Fake identity provider" }), "the browser was sent to the fake provider: is the binary built with -tags fakeidp?").toBeVisible();
  await page.getByRole("button", { name: "Approve" }).click();
}

/** The code at the end of a sign-in: the browser is at the redirect URI of the application. */
export async function codeOf(page: Page): Promise<string> {
  await page.waitForURL(/\/cb\?/);
  const url = new URL(page.url());
  expect(url.searchParams.get("error"), "no error in the redirect to the application").toBeNull();
  expect(url.searchParams.get("state")).toBe("st");
  return url.searchParams.get("code") ?? "";
}

export interface Tokens {
  access: Record<string, any>;
  id: Record<string, any>;
}

/** The claims of a JWT. The signature is not checked: the test only reads what Tugra put in. */
export function claims(jwt: string): Record<string, any> {
  return JSON.parse(Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8")) as Record<string, any>;
}

/** The application's exchange of the code for tokens. */
export async function exchange(page: Page, tenant: string, code: string, verifier: string): Promise<Tokens> {
  const response = await page.request.post(`/t/${tenant}/oauth/token`, {
    form: { grant_type: "authorization_code", client_id: "app", code, redirect_uri: `${origin}/cb`, code_verifier: verifier },
  });
  expect(response.status(), "the token endpoint takes the code").toBe(200);
  const body = (await response.json()) as { access_token: string; id_token: string };
  return { access: claims(body.access_token), id: claims(body.id_token) };
}
