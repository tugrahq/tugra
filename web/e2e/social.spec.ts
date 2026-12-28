// Sign in with Google and Apple, end to end: the binary is built with -tags fakeidp and sends the
// browser to the fake provider (fake.ts), which the test tells who signs in. An application with its
// own screen starts the flow with idp_hint, gets a code, and exchanges it for tokens that say `fed`
// and `idp`. Also: the link to an account that exists, the clean-up of an account whose address was
// never verified, the form_post of Apple (a cross-site POST), the second factor, a denied sign-in, and
// the list of linked accounts in the panel with its unlink. Each project has its own tenants, and the
// fake knows its person by tenant, so the light and dark runs do not meet.

import { expect, test, type Page } from "@playwright/test";
import { approve, authorization, codeOf, credentials, exchange, person, register, type Person } from "./fake";
import { asAdmin, call, enrolmentSecret, inspect, keepPageRecoveryCodes, newPassword, panelSignIn, totp } from "./support";

test.describe.configure({ mode: "serial" });

const origin = process.env.TUGRA_E2E_ORIGIN ?? "";
let suffix = "";
let tenant = "";
let mfaTenant = "";

const people = (tag: string, provider: "google" | "apple", extra: Partial<Person> = {}): Person => ({
  Subject: `${provider}-${tag}-${suffix}`,
  Email: `${tag}-${suffix}@social.test`,
  Name: "",
  EmailVerified: true,
  // A Workspace account: Google links by address only where it runs the mail.
  ...(provider === "google" ? { HostedDomain: "social.test" } : {}),
  ...extra,
});

/** A tenant with the public client `app` and both providers, with sign-up on. */
async function makeTenant(page: Page, id: string, mfa?: "required"): Promise<void> {
  const keys = await credentials();
  await call(page, "POST", "/tenants", { id, name: `Social ${id}` });
  await call(page, "POST", `/tenants/${id}/clients`, {
    id: "app",
    public: true,
    grants: ["authorization_code"],
    scopes: ["openid", "profile", "email"],
    redirect_uris: [`${origin}/cb`],
  });
  await call(page, "PUT", `/tenants/${id}/identity-providers/google`, { enabled: true, allow_sign_up: true, ...keys.google });
  await call(page, "PUT", `/tenants/${id}/identity-providers/apple`, {
    enabled: true,
    allow_sign_up: true,
    client_id: keys.apple.client_id,
    team_id: keys.apple.team_id,
    key_id: keys.apple.key_id,
    private_key: keys.apple.private_key,
  });
  if (mfa !== undefined) {
    const settings = await call(page, "GET", `/tenants/${id}/settings`);
    delete settings.locked;
    await call(page, "PUT", `/tenants/${id}/settings`, { ...settings, mfa });
  }
  await register(id);
}

async function createUser(page: Page, id: string, email: string, name: string, password: string, verified: boolean): Promise<string> {
  const user = await call(page, "POST", `/tenants/${id}/users`, { email, name, password });
  if (verified) {
    await call(page, "PUT", `/tenants/${id}/users/${user.id}/email-verified`);
  }
  return user.id as string;
}

test.beforeAll(async ({ browser }, info) => {
  suffix = `${info.project.name}-${Date.now().toString(36)}`.replace(/[^a-z0-9-]/g, "");
  tenant = `soc-${suffix}`;
  mfaTenant = `socmfa-${suffix}`;
  const context = await browser.newContext(info.project.use);
  try {
    const page = await context.newPage();
    await asAdmin(page);
    await makeTenant(page, tenant);
    await makeTenant(page, mfaTenant, "required");
  } finally {
    await context.close();
  }
});

test("an application starts the sign-in with idp_hint and gets a code for tokens that say fed and google", async ({ page }) => {
  const who = people("first", "google", { Name: "First Person" });
  await person(tenant, "google", who);
  const request = authorization(tenant, { idp_hint: "google" });
  await page.goto(request.path);
  await approve(page);
  const tokens = await exchange(page, tenant, await codeOf(page), request.verifier);
  for (const [name, claims] of Object.entries(tokens)) {
    expect(claims.amr, `amr of the ${name} token`).toEqual(["fed"]);
    expect(claims.idp, `idp of the ${name} token`).toBe("google");
  }
  expect(tokens.id.email).toBe(who.Email);
  expect(tokens.id.sub).toMatch(/^[0-9a-f-]{36}$/);

  // The second sign-in finds the same user, by the subject of the provider. The browser has a session now, so the application asks for a new sign-in.
  const again = authorization(tenant, { idp_hint: "google", prompt: "login" });
  await page.goto(again.path);
  await approve(page);
  expect((await exchange(page, tenant, await codeOf(page), again.verifier)).id.sub).toBe(tokens.id.sub);
});

test("a person who has an account is linked by the verified address, and the password stays", async ({ page }) => {
  await asAdmin(page);
  const who = people("linked", "google");
  const password = newPassword();
  const id = await createUser(page, tenant, who.Email, "Linked Person", password, true);
  await person(tenant, "google", who);
  const request = authorization(tenant, { idp_hint: "google" });
  await page.goto(request.path);
  await approve(page);
  const tokens = await exchange(page, tenant, await codeOf(page), request.verifier);
  expect(tokens.id.sub, "the account that exists, not a new one").toBe(id);
  expect(tokens.id.idp).toBe("google");
  const linked = await call(page, "GET", `/tenants/${tenant}/users/${id}/identities`);
  expect(linked.items.map((i: { provider: string; email: string }) => [i.provider, i.email])).toEqual([["google", who.Email]]);
});

test("an account whose address was never verified loses its password when the person links it", async ({ page, browser }, info) => {
  await asAdmin(page);
  const who = people("early", "google");
  const password = newPassword();
  // Somebody registered the address first, with a password that only they know.
  const id = await createUser(page, tenant, who.Email, "Early Bird", password, false);
  await person(tenant, "google", who);
  const request = authorization(tenant, { idp_hint: "google" });
  await page.goto(request.path);
  await approve(page);
  expect((await exchange(page, tenant, await codeOf(page), request.verifier)).id.sub).toBe(id);

  const stranger = await browser.newContext(info.project.use);
  try {
    const other = await stranger.newPage();
    await panelSignIn(other, tenant, who.Email, password);
    await expect(other.getByRole("alert")).toContainText("not right");
  } finally {
    await stranger.close();
  }
});

test("Apple answers with a cross-site form post, and the name it sends once becomes the display name", async ({ page }, info) => {
  const who = people("apple", "apple", { Name: "Ada Lovelace" });
  await person(tenant, "apple", who);
  // From the sign-in page of the tenant, with the button.
  const request = authorization(tenant);
  await page.goto(request.path);
  await expect(page.getByRole("link", { name: "Continue with Google" })).toBeVisible();
  await inspect(page, info, "builtin-sign-in-social");
  await page.getByRole("link", { name: "Continue with Apple" }).click();
  await approve(page);
  const tokens = await exchange(page, tenant, await codeOf(page), request.verifier);
  expect(tokens.access.amr).toEqual(["fed"]);
  expect(tokens.id.idp).toBe("apple");
  expect(tokens.id.name).toBe("Ada Lovelace");
  expect(tokens.id.email).toBe(who.Email);
});

test("a person who cancels at the provider sends the application back with access_denied", async ({ page }) => {
  await person(tenant, "google", people("cancel", "google"));
  await page.goto(authorization(tenant, { idp_hint: "google" }).path);
  await expect(page.getByRole("heading", { name: "Fake identity provider" })).toBeVisible();
  await page.getByRole("button", { name: "Deny" }).click();
  await page.waitForURL(/\/cb\?/);
  const url = new URL(page.url());
  expect(url.searchParams.get("error")).toBe("access_denied");
  expect(url.searchParams.get("state")).toBe("st");
  expect(url.searchParams.get("code")).toBeNull();
});

test("a tenant that requires a second factor still asks for it after Google", async ({ page }) => {
  const who = people("mfa", "google");
  await person(mfaTenant, "google", who);
  const first = authorization(mfaTenant, { idp_hint: "google" });
  await page.goto(first.path);
  await approve(page);
  // The verified address of the provider is the proof that an enrolment code would give, so the set-up comes at once.
  await expect(page).toHaveURL(/\/login\/mfa/);
  await page.getByRole("button", { name: "Set up" }).click();
  const secret = await enrolmentSecret(page);
  await page.getByLabel(/code/i).fill(totp(secret));
  await page.getByRole("button", { name: "Confirm" }).click();
  await keepPageRecoveryCodes(page);
  const tokens = await exchange(page, mfaTenant, await codeOf(page), first.verifier);
  expect(tokens.access.amr).toEqual(["fed", "otp", "mfa"]);
  expect(tokens.id.idp).toBe("google");

  // The next sign-in asks for the code of the factor.
  const second = authorization(mfaTenant, { idp_hint: "google" });
  await page.context().clearCookies();
  await page.goto(second.path);
  await approve(page);
  await expect(page).toHaveURL(/\/login\/mfa/);
  await page.getByLabel(/code/i).fill(totp(secret, Date.now() + 30_000));
  await page.getByRole("button", { name: /^(confirm|verify|continue|sign in)$/i }).click();
  expect((await exchange(page, mfaTenant, await codeOf(page), second.verifier)).access.amr).toEqual(["fed", "otp", "mfa"]);
});

test("the panel lists the linked accounts, unlinks one, and says why the last way to sign in stays", async ({ page }, info) => {
  await asAdmin(page);
  const find = async (email: string) => {
    const list = await call(page, "GET", `/tenants/${tenant}/users?q=${encodeURIComponent(email)}`);
    return (list.items as { id: string; email: string }[]).find((u) => u.email === email)!.id;
  };
  const withPassword = await find(people("linked", "google").Email);
  const socialOnly = await find(people("first", "google").Email);

  // The person who also has a password: the link can go.
  await page.goto(`/admin/users/${withPassword}?tenant=${tenant}`);
  const region = page.getByRole("region", { name: "Linked accounts" });
  const row = region.getByRole("listitem");
  await expect(row).toHaveCount(1);
  await expect(row).toContainText("Google");
  await expect(row).toContainText(people("linked", "google").Email);
  await inspect(page, info, "user-linked-accounts");
  await row.getByRole("button", { name: "Unlink" }).click();
  await row.getByRole("button", { name: "Unlink" }).last().click();
  await expect(region).toContainText("No account at a sign-in provider is linked");
  expect((await call(page, "GET", `/tenants/${tenant}/users/${withPassword}/identities`)).items).toEqual([]);

  // The person who has only Google: the last way to sign in is not taken away.
  await page.goto(`/admin/users/${socialOnly}?tenant=${tenant}`);
  const only = page.getByRole("region", { name: "Linked accounts" });
  await only.getByRole("button", { name: "Unlink" }).click();
  await only.getByRole("button", { name: "Unlink" }).last().click();
  await expect(only.getByRole("alert")).toContainText("only way this user can sign in");
  await expect(only.getByRole("listitem")).toHaveCount(1);
  await inspect(page, info, "user-last-sign-in-method");
});
