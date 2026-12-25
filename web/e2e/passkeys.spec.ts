// Passkeys, end to end, in Chromium with a virtual authenticator (the DevTools WebAuthn domain): a
// person adds a passkey on the account page, signs in with it in place of the password, and answers the
// second step of a password sign-in with it. The tokens say how: hwk, and user and mfa because the
// authenticator checked the person. Other browsers have no virtual authenticator, so they skip it.

import { expect, test, type Page } from "@playwright/test";
import { authorization, codeOf, exchange } from "./fake";
import { asAdmin, call, newPassword } from "./support";

test.describe.configure({ mode: "serial" });

let tenant = "";
const email = "ada@passkeys.test";
const password = newPassword();

test.beforeAll(async ({ browser }, info) => {
  if (info.project.name.includes("firefox") || info.project.name.includes("webkit")) return;
  tenant = `pk-${info.project.name}-${Date.now().toString(36)}`.replace(/[^a-z0-9-]/g, "");
  const context = await browser.newContext(info.project.use);
  try {
    const page = await context.newPage();
    await asAdmin(page);
    await call(page, "POST", "/tenants", { id: tenant, name: `Passkeys ${tenant}` });
    await call(page, "POST", `/tenants/${tenant}/clients`, {
      id: "app",
      public: true,
      grants: ["authorization_code"],
      scopes: ["openid", "profile", "email"],
      redirect_uris: [`${process.env.TUGRA_E2E_ORIGIN}/cb`],
    });
    const user = await call(page, "POST", `/tenants/${tenant}/users`, { email, name: "Ada", password });
    await call(page, "PUT", `/tenants/${tenant}/users/${user.id}/email-verified`);
  } finally {
    await context.close();
  }
});

/** A virtual authenticator that is a platform key, keeps discoverable credentials and checks the person. */
async function virtualAuthenticator(page: Page): Promise<void> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
}

test("a person adds a passkey, signs in with it, and uses it as the second step", async ({ page }, info) => {
  test.skip(info.project.name.includes("firefox") || info.project.name.includes("webkit"), "the virtual authenticator is Chromium only");
  await virtualAuthenticator(page);

  // Sign in with the password and add a passkey on the account page.
  const first = authorization(tenant);
  await page.goto(first.path);
  await page.getByLabel("Email or username").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  // The user has no passkey yet, so the password is the whole sign-in.
  await codeOf(page);

  await page.goto(`/t/${tenant}/account`);
  await expect(page.getByText("You have no passkey.")).toBeVisible();
  await page.locator("#passkey_password").fill(password);
  await page.locator("#passkey_name").fill("Test key");
  await page.getByRole("button", { name: "Add a passkey" }).click();
  await page.getByRole("button", { name: "Make a passkey" }).click();
  await expect(page.getByText("Test key, added")).toBeVisible();

  // Sign in with the passkey in place of the password.
  const second = authorization(tenant, { prompt: "login" });
  await page.goto(second.path);
  await page.getByRole("button", { name: "Sign in with a passkey" }).click();
  await page.getByRole("button", { name: "Use a passkey" }).click();
  const tokens = await exchange(page, tenant, await codeOf(page), second.verifier);
  expect(tokens.id.amr).toEqual(["hwk", "user", "mfa"]);
  expect(tokens.access.amr).toEqual(["hwk", "user", "mfa"]);

  // The password is the first step now, and the passkey is the second.
  const third = authorization(tenant, { prompt: "login" });
  await page.goto(third.path);
  await page.getByLabel("Email or username").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Use your passkey" })).toBeVisible();
  await page.getByRole("button", { name: "Use a passkey" }).click();
  await page.getByRole("button", { name: "Use a passkey" }).click();
  const done = await exchange(page, tenant, await codeOf(page), third.verifier);
  expect(done.id.amr).toEqual(["pwd", "hwk", "user", "mfa"]);
});
