// Visual regression of the panel and the built-in pages: a picture of each
// screen, compared with the committed baselines in e2e/baselines (a small
// tolerance, see playwright.config.ts). Only the nightly workflow runs it, in
// Chromium in the pinned Playwright image (scripts/e2e/playwright.sh visual),
// because a picture depends on the browser build, its libraries and the fonts.
//
// What changes from run to run is made fixed before the picture: times, ids,
// the key of a second factor. A tenant of its own per colour scheme, with
// fixed names, so the pictures show the same data every night.
//
// A change of the CSS or of a screen changes pictures. Look at the new ones
// (`scripts/e2e/playwright.sh update-visual`, then `git diff --stat`, then open
// the files), and commit them with the change. CONTRIBUTING.md has the steps.

import { expect, test, type Page } from "@playwright/test";
import { createHash } from "node:crypto";
import { approve, authorization, credentials, person, register } from "./fake";
import { asAdmin, call, codeFor, newPassword, panelSignIn, proveEnrolment } from "./support";

test.describe.configure({ mode: "serial" });

let realm = "";
const password = { ann: newPassword(), bob: newPassword() };

test.beforeAll(({}, info) => {
  realm = `visual-${info.project.name.replace("visual-", "")}`;
});

const at = (path: string) => `/admin/${path}${path.includes("?") ? "&" : "?"}tenant=${realm}`;

/** Replaces what changes from run to run by fixed text of the same shape. */
async function freeze(page: Page): Promise<void> {
  await page.evaluate(() => {
    const uuid = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g;
    const date = /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{1,2}, \d{4}(?:,? \d{1,2}:\d{2}(?::\d{2})? [AP]M(?: UTC)?)?/g;
    const iso = /\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?/g;
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n !== null; n = walker.nextNode()) {
      n.nodeValue = (n.nodeValue ?? "")
        .replace(uuid, "00000000-0000-4000-8000-000000000000")
        .replace(date, "Jan 1, 2027, 12:00 PM UTC")
        .replace(iso, "2027-01-01T12:00:00Z");
    }
    // The id of an audit event counts all events of the database, the two colour schemes together.
    for (const dt of document.querySelectorAll("dt")) {
      if (dt.textContent === "Event id" && dt.nextElementSibling !== null) dt.nextElementSibling.textContent = "1";
    }
    // The address to register at a provider holds the origin of this run: the same text in every run.
    for (const input of document.querySelectorAll<HTMLInputElement>("input[readonly].mono")) {
      input.value = input.value.replace(/^https?:\/\/localhost:\d+/, "https://id.example.test");
    }
    // Values of fields (a date filter, a key) and the key of a second factor.
    for (const el of document.querySelectorAll<HTMLElement>(".secret")) el.textContent = "ABCD EFGH IJKL MNOP QRST UVWX YZ23 4567";
  });
}

/** One picture of the whole page, with the name of the screen. */
async function shot(page: Page, name: string): Promise<void> {
  await page.evaluate(() => document.fonts.ready);
  await freeze(page);
  // A click scrolls, and the sticky sidebar would be drawn where the scroll ended.
  await page.evaluate(() => window.scrollTo(0, 0));
  // The QR code holds a key made for the run: a plain box in its place.
  await expect(page).toHaveScreenshot(`${name}.png`, { fullPage: true, mask: [page.locator("svg.qr")], maskColor: "#808080" });
}

test("the sign-in page", async ({ page }) => {
  await page.goto("/admin/");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  await shot(page, "panel-sign-in");
  await page.getByLabel("Email or username").fill("nobody@example.test");
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await shot(page, "panel-sign-in-wrong");
});

test("the screens of the system realm", async ({ page }) => {
  await asAdmin(page);
  await shot(page, "system-users");
  await page.goto("/admin/roles");
  await expect(page.getByRole("heading", { name: "Roles", level: 1 })).toBeVisible();
  await shot(page, "system-roles");
  await page.goto("/admin/settings?view=tenants");
  await expect(page.getByRole("button", { name: "Create tenant" })).toBeVisible();
  await shot(page, "system-tenants");
  await page.getByRole("button", { name: "Create tenant" }).click();
  await shot(page, "system-tenant-form");
  await page.getByLabel("Id", { exact: true }).fill(realm);
  await page.getByLabel("Name").fill("Visual tenant");
  await page.getByRole("button", { name: "Create tenant" }).last().click();
  await expect(page.getByRole("list", { name: "Tenants" })).toContainText(realm);
  await shot(page, "system-tenants-created");
  await page.goto(at("audit-log"));
  await expect(page.getByText(`No events for ${realm}.`)).toBeVisible();
  await shot(page, "audit-log-no-events");
});

test("the screens of a tenant", async ({ page }) => {
  await asAdmin(page);
  await page.goto(at("settings"));
  await expect(page.getByRole("region", { name: "MFA policy" })).toBeVisible();
  await shot(page, "tenant-settings");
  await page.goto(at("settings?view=smtp"));
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await shot(page, "tenant-smtp");

  await page.goto(at("roles"));
  await page.getByRole("button", { name: "Create role" }).first().click();
  await page.getByLabel("Id", { exact: true }).fill("support");
  await page.getByLabel("tugra:users:read", { exact: true }).check();
  await page.getByLabel("tugra:audit:read", { exact: true }).check();
  await shot(page, "tenant-role-form");
  await page.getByRole("button", { name: "Create role" }).last().click();
  await expect(page.getByRole("heading", { name: "support", level: 1 })).toBeVisible();
  await shot(page, "tenant-role");
  await page.goto(at("roles"));
  await shot(page, "tenant-roles");
  await page.goto(at("roles?view=permissions"));
  await shot(page, "tenant-permissions");

  await page.goto(at("clients"));
  await page.getByRole("button", { name: "Create client" }).first().click();
  await page.getByLabel("Id", { exact: true }).fill("app");
  await page.getByLabel("Public client").check();
  await page.getByLabel("authorization_code").check();
  await page.getByLabel("openid").check();
  await page.getByLabel("Redirect URIs", { exact: true }).fill("https://app.example.test/callback");
  await shot(page, "tenant-client-form");
  await page.getByRole("button", { name: "Create client" }).last().click();
  await expect(page.getByRole("heading", { name: "app", level: 1 })).toBeVisible();
  await shot(page, "tenant-client");
  await page.goto(at("clients"));
  await shot(page, "tenant-clients");

  for (const [email, name, pass, role] of [
    ["ann@visual.test", "Ann Support", password.ann, "support"],
    ["bob@visual.test", "Bob Plain", password.bob, undefined],
  ] as const) {
    await page.goto(at("users"));
    await page.getByRole("button", { name: "Create user" }).first().click();
    await page.getByLabel("Email", { exact: true }).fill(email);
    await page.locator("#create-name").fill(name);
    await page.getByLabel("Password", { exact: true }).fill(pass);
    await page.getByRole("button", { name: "Create user" }).last().click();
    await expect(page.getByRole("heading", { name, level: 1 })).toBeVisible();
    if (role !== undefined) {
      const roles = page.getByRole("region", { name: "Roles" });
      await roles.getByLabel("Role to add").selectOption(role);
      await roles.getByRole("button", { name: "Add role" }).click();
      await expect(roles.getByText(role, { exact: true }).first()).toBeVisible();
      await shot(page, "tenant-user");
    }
  }
  await page.goto(at("users"));
  await expect(page.getByRole("list", { name: "Users" })).toContainText("Bob Plain");
  await shot(page, "tenant-users");
  await page.goto(at("users/invitations"));
  await shot(page, "tenant-invitations");
});

test("the audit log", async ({ page }) => {
  await asAdmin(page);
  await page.goto(at("audit-log?action=role.create"));
  const list = page.getByRole("list", { name: "Audit events" });
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await shot(page, "audit-log");
  await list.getByRole("listitem").first().getByRole("button", { name: "role.create" }).click();
  await shot(page, "audit-log-event");
  await page.goto(at("audit-log?action=no.such.action"));
  await expect(page.getByText("No event matches these filters.")).toBeVisible();
  await shot(page, "audit-log-empty");
});

test("the built-in pages", async ({ page }) => {
  const verifier = "visual-" + "x".repeat(50);
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  // The client "app" of the previous test is public, with this redirect address.
  const authorize = `/t/${realm}/authorize?response_type=code&client_id=app&redirect_uri=${encodeURIComponent("https://app.example.test/callback")}&scope=openid&state=s&code_challenge=${challenge}&code_challenge_method=S256`;
  await page.goto(authorize);
  await expect(page.getByRole("button", { name: /^sign in$/i })).toBeVisible();
  await shot(page, "builtin-sign-in");
  await page.getByLabel(/email or username/i).fill("bob@visual.test");
  await page.getByLabel(/password/i).fill("not-the-password");
  await page.getByRole("button", { name: /^sign in$/i }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await shot(page, "builtin-sign-in-wrong");
  for (const [name, path] of [
    ["builtin-forgot-password", `/t/${realm}/forgot-password`],
    ["builtin-reset-password", `/t/${realm}/reset-password`],
    ["builtin-invitation", `/t/${realm}/accept-invitation`],
    ["builtin-sign-out", `/t/${realm}/logout`],
  ] as const) {
    await page.goto(path);
    await expect(page.locator("body")).not.toBeEmpty();
    await shot(page, name);
  }

  // A request that cannot be trusted ends on the error page.
  await page.goto(`/t/${realm}/authorize?client_id=no-such-client&redirect_uri=${encodeURIComponent("https://app.example.test/callback")}`);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await shot(page, "builtin-error");

  // The account page of a user who signed in. The application does not exist: the sign-in answers with
  // the redirect to it, which is all that is needed, and the browser is sent to the account page instead.
  await page.goto(authorize);
  await page.getByLabel(/email or username/i).fill("bob@visual.test");
  await page.getByLabel(/password/i).fill(password.bob);
  const signedIn = page.waitForResponse((r) => r.url().endsWith(`/t/${realm}/login`) && r.status() === 303);
  await page.getByRole("button", { name: /^sign in$/i }).click();
  await signedIn;
  await page.goto(`/t/${realm}/account`).catch(() => undefined);
  await page.waitForURL(`**/t/${realm}/account`);
  await expect(page.getByRole("heading", { name: "Your account", level: 1 })).toBeVisible();
  await shot(page, "builtin-account");
});

test("the sign-in providers and the linked accounts", async ({ page }) => {
  const keys = await credentials();
  await asAdmin(page);
  await page.goto(at("settings?view=providers"));
  await expect(page.getByRole("region", { name: "Google" })).toBeVisible();
  await shot(page, "tenant-providers-none");

  const google = page.getByRole("region", { name: "Google" });
  await google.getByRole("button", { name: "Set up Google" }).click();
  await google.getByLabel("Client ID").fill(keys.google.client_id);
  await google.getByLabel("Client secret").fill(keys.google.client_secret);
  await google.getByLabel("Let people without an account sign up with Google").check();
  await shot(page, "tenant-providers-google-form");
  await google.getByRole("button", { name: "Save" }).click();
  await expect(google).toContainText("People can sign in with Google.");

  const apple = page.getByRole("region", { name: "Apple" });
  await apple.getByRole("button", { name: "Set up Apple" }).click();
  await apple.getByLabel("Services ID").fill(keys.apple.client_id);
  await apple.getByLabel("Team ID").fill(keys.apple.team_id);
  await apple.getByLabel("Key ID").fill(keys.apple.key_id);
  await apple.getByLabel("Private key (.p8 file)").fill(keys.apple.private_key);
  await apple.getByLabel("Offer Sign in with Apple").uncheck();
  // The key is made for the run: a plain box in its place.
  await apple.getByLabel("Private key (.p8 file)").evaluate((area: HTMLTextAreaElement) => {
    area.value = "-----BEGIN PRIVATE KEY-----";
  });
  await shot(page, "tenant-providers-apple-form");
  await apple.getByRole("button", { name: "Save" }).click();
  await expect(apple).toContainText("turned off");
  await shot(page, "tenant-providers");

  // A person with a verified address signs in with Google: the account is linked, and the page lists it.
  await register(realm);
  await person(realm, "google", { Subject: "visual-google-subject", Email: "cleo@visual.test", Name: "Cleo Linked", EmailVerified: true, HostedDomain: "visual.test" });
  const cleo = (await call(page, "POST", `/tenants/${realm}/users`, { email: "cleo@visual.test", name: "Cleo Linked", password: newPassword() })).id as string;
  await call(page, "PUT", `/tenants/${realm}/users/${cleo}/email-verified`);

  const app = await page.context().newPage();
  const request = authorization(realm, { scope: "openid" }, "https://app.example.test/callback");
  await app.goto(request.path);
  // The sign-in page of the tenant offers what is on, and only that.
  await expect(app.getByRole("link", { name: "Continue with Google" })).toBeVisible();
  await expect(app.getByRole("link", { name: "Continue with Apple" })).toHaveCount(0);
  await shot(app, "builtin-sign-in-providers");
  await app.getByRole("link", { name: "Continue with Google" }).click();
  await approve(app);
  // The browser is sent on to the application, which does not exist here: the link is what counts.
  await expect.poll(async () => ((await call(page, "GET", `/tenants/${realm}/users/${cleo}/identities`)).items as unknown[]).length).toBe(1);
  await app.close();

  await page.goto(at(`users/${cleo}`));
  await expect(page.getByRole("region", { name: "Linked accounts" }).getByRole("listitem")).toHaveCount(1);
  await shot(page, "tenant-user-linked");
});

test("the second factor pages", async ({ page, browser }, info) => {
  // The tenant asks for a second factor: the sign-in of a user leads to the set-up.
  await asAdmin(page);
  await page.goto(at("settings"));
  const mfa = page.getByRole("region", { name: "MFA policy" });
  await mfa.getByRole("button", { name: "Edit mfa policy" }).click();
  await mfa.getByLabel(/^required/).check();
  await shot(page, "tenant-mfa-policy");
  await mfa.getByRole("button", { name: "Save policy" }).click();
  await mfa.getByRole("button", { name: "Change policy" }).click();
  await expect(mfa).toContainText("required.");

  const context = await browser.newContext(info.project.use);
  const ann = await context.newPage();
  await panelSignIn(ann, realm, "ann@visual.test", password.ann);
  await expect(ann.getByLabel("Enrolment code")).toBeVisible();
  await shot(ann, "panel-mfa-proof");
  await proveEnrolment(ann, await codeFor(browser, info, at("users"), "Ann Support"));
  await expect(ann.getByRole("button", { name: "Turn on and sign in" })).toBeEnabled();
  await shot(ann, "panel-mfa-enrol");
  await context.close();
});
