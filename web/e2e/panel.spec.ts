// The flow of administrators through the panel, in one run per colour scheme,
// each in its own tenant: sign in, a tenant with roles, a client and users, a
// second factor and its reset, the audit log (filters, paging, an event with
// markup, a caller without the right), sign out. Every screen on the way is
// checked with axe and photographed. The steps depend on each other (the
// tenant, then its users), so they run in order; each signs in by itself.

import { expect, test, type Page } from "@playwright/test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { startMailSink } from "./mailsink";
import { admin, api, asAdmin, codeFor, enrolmentSecret, inspect, issueCode, keepPageRecoveryCodes, keepPanelRecoveryCodes, newPassword, panelSignIn, panelSignInWithEnrolment, panelSignOut, proveEnrolment, tabStops, totp } from "./support";

test.describe.configure({ mode: "serial" });

let tenant = "";
let suffix = "";
const password = { ann: newPassword(), bob: newPassword(), cy: newPassword(), dee: newPassword(), eve: newPassword() };
const markup = `<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>`;

test.beforeAll(({}, info) => {
  suffix = `${info.project.name}-${Date.now().toString(36)}`;
  tenant = `e2e-${suffix}`;
});

/** The address of a screen for the tenant of this run. */
const at = (path: string) => `/admin/${path}${path.includes("?") ? "&" : "?"}tenant=${tenant}`;

async function createUser(page: Page, email: string, name: string, pass: string, role?: string): Promise<void> {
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
  }
}

test("the sign-in page works with a keyboard and has no violation", async ({ page }, info) => {
  await page.goto("/admin/");
  await expect(page.getByLabel("Email or username")).toBeFocused();
  await inspect(page, info, "sign-in");
  // A wrong password says so, in words that do not tell what exists.
  await page.getByLabel("Email or username").fill(admin.login);
  await page.getByLabel("Password").fill("not-the-password");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("alert")).toContainText("not right");
  expect(await tabStops(page, 3)).toEqual(["Email or username", "Password", "Sign in"]);
});

test("the administrator signs in, and the menu has five entries in a sensible tab order", async ({ page }, info) => {
  await asAdmin(page);
  await expect(page.getByRole("navigation", { name: "Main" }).getByRole("link")).toHaveText(["Users", "Roles", "Clients", "Audit log", "Settings"]);
  await expect(page.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
  await inspect(page, info, "users-system");
  expect(await tabStops(page, 7)).toEqual(["Tenant", "Users", "Roles", "Clients", "Audit log", "Settings", "Sign out"]);
});

test("a tenant is created and its settings are changed, with markup in the page title", async ({ page }, info) => {
  await asAdmin(page);
  await page.goto("/admin/settings?view=tenants");
  await expect(page.getByRole("button", { name: "Create tenant" })).toBeVisible();
  await inspect(page, info, "tenants");
  await page.getByRole("button", { name: "Create tenant" }).click();
  await page.getByLabel("Id", { exact: true }).fill(tenant);
  await page.getByLabel("Name").fill(`E2E ${suffix}`);
  await page.getByRole("button", { name: "Create tenant" }).last().click();
  await expect(page.getByRole("list", { name: "Tenants" })).toContainText(tenant);

  // A tenant without events says so, and leads on to the system events.
  const quiet = `quiet-${suffix}`;
  await page.getByRole("button", { name: "Create tenant" }).click();
  await page.getByLabel("Id", { exact: true }).fill(quiet);
  await page.getByLabel("Name").fill(`Quiet ${suffix}`);
  await page.getByRole("button", { name: "Create tenant" }).last().click();
  await expect(page.getByRole("list", { name: "Tenants" })).toContainText(quiet);
  await page.goto(`/admin/audit-log?tenant=${quiet}`);
  await expect(page.getByText(`No events for ${quiet}.`)).toBeVisible();
  await inspect(page, info, "audit-log-no-events");
  await page.getByRole("link", { name: "Show system events" }).click();
  await expect(page.getByRole("list", { name: "Audit events" }).getByRole("listitem").first()).toBeVisible();
  await expect(page.getByText("Show system events")).toHaveCount(0);

  await page.goto(at("settings"));
  await expect(page.getByRole("region", { name: "MFA policy" })).toBeVisible();
  await inspect(page, info, "settings");
  const title = page.getByRole("region", { name: "Page title and logo" });
  await title.getByRole("button", { name: "Edit page title and logo" }).click();
  await title.getByLabel("Page title").fill(markup);
  await title.getByRole("button", { name: "Save" }).click();
  await expect(title).toContainText(markup);
  await expect(page.locator("main img, main script")).toHaveCount(0);

  await page.goto(at("settings?view=smtp"));
  await expect(page.getByRole("heading", { name: "Settings", level: 1 })).toBeVisible();
  await inspect(page, info, "smtp");
});

test("the sign-in providers are set up, changed and removed, and the secret is never shown again", async ({ page }, info) => {
  await asAdmin(page);
  const origin = info.project.use.baseURL ?? "";
  await page.goto(at("settings?view=providers"));
  await expect(page.getByRole("navigation", { name: "Settings views" }).getByRole("link")).toHaveText(["Settings", "Email server", "Sign-in providers", "LDAP", "SAML applications", "Tenants"]);
  const google = page.getByRole("region", { name: "Google" });
  const apple = page.getByRole("region", { name: "Apple" });
  // Nothing is set up: the screen says so, and already shows the address to register at the provider.
  await expect(google).toContainText("Not set up. People cannot sign in with Google.");
  await expect(google.getByLabel("Redirect address for Google", { exact: true })).toHaveValue(`${origin}/t/${tenant}/login/social/google/callback`);
  await expect(apple.getByLabel("Redirect address for Apple", { exact: true })).toHaveValue(`${origin}/t/${tenant}/login/social/apple/callback`);
  await inspect(page, info, "providers-none");

  // Google: the secret is typed once, and the sign-up switch says what it does.
  await google.getByRole("button", { name: "Set up Google" }).click();
  await expect(google.getByText("This is the first self-registration of Tugra")).toBeVisible();
  await expect(google.getByLabel("Let people without an account sign up with Google")).not.toBeChecked();
  await google.getByLabel("Client ID").fill("e2e-client.apps.example");
  await google.getByLabel("Client secret").fill("e2e-secret-value");
  await inspect(page, info, "providers-google-form");
  await google.getByRole("button", { name: "Save" }).click();
  await expect(google).toContainText("People can sign in with Google.");
  await expect(google).toContainText("e2e-client.apps.example");
  await expect(google).toContainText("Existing accounts only");
  await expect(google.getByLabel("Redirect address for Google", { exact: true })).toHaveValue(`${origin}/t/${tenant}/login/social/google/callback`);
  await expect(page.getByText("e2e-secret-value")).toHaveCount(0);
  await inspect(page, info, "providers-google");

  // A change keeps the stored secret while the client stays, and asks for a new one when the client changes.
  await google.getByRole("button", { name: "Edit Google" }).click();
  await expect(google.getByLabel("Client secret")).toHaveValue("");
  await google.getByLabel("Let people without an account sign up with Google").check();
  await google.getByRole("button", { name: "Save" }).click();
  await expect(google).toContainText("Anyone gets an account");
  await google.getByRole("button", { name: "Edit Google" }).click();
  await google.getByLabel("Client ID").fill("another-client.apps.example");
  await expect(google.getByRole("alert")).toContainText("Enter the secret again");
  await google.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("alert").first()).toBeVisible();
  await google.getByRole("button", { name: "Cancel" }).click();
  await expect(google).toContainText("e2e-client.apps.example");

  // Apple: services ID, team and key id, and the private key of the .p8 file.
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  await apple.getByRole("button", { name: "Set up Apple" }).click();
  await apple.getByLabel("Services ID").fill("com.example.e2e.signin");
  await apple.getByLabel("Team ID").fill("TEAM123456");
  await apple.getByLabel("Key ID").fill("KEY1234567");
  await apple.getByLabel("Private key (.p8 file)").fill(privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  await apple.getByLabel("Offer Sign in with Apple").uncheck();
  await inspect(page, info, "providers-apple-form");
  await apple.getByRole("button", { name: "Save" }).click();
  await expect(apple).toContainText("turned off");
  await expect(apple).toContainText("TEAM123456");
  await expect(apple).toContainText("Stored");
  await inspect(page, info, "providers-both");

  // Removing asks first.
  await apple.getByRole("button", { name: "Remove" }).click();
  await apple.getByRole("group", { name: "Remove" }).getByRole("button", { name: "Remove" }).click();
  await expect(apple).toContainText("Not set up. People cannot sign in with Apple.");

  // The system realm has no authorization endpoint and so no providers.
  await page.goto("/admin/settings");
  await expect(page.getByRole("navigation", { name: "Settings views" }).getByRole("link")).toHaveText(["Settings", "Email server", "Text messages", "Tenants"]);
  await page.goto("/admin/settings?view=providers");
  await expect(page.getByRole("region", { name: "MFA policy" })).toBeVisible();
});

test("roles and a client are created", async ({ page }, info) => {
  await asAdmin(page);
  const make = async (id: string, permissions: string[]) => {
    await page.goto(at("roles"));
    await page.getByRole("button", { name: "Create role" }).first().click();
    await page.getByLabel("Id", { exact: true }).fill(id);
    for (const p of permissions) await page.getByLabel(p, { exact: true }).check();
    await page.getByRole("button", { name: "Create role" }).last().click();
    await expect(page.getByRole("heading", { name: id, level: 1 })).toBeVisible();
  };
  await make("support", ["tugra:users:read", "tugra:users:write", "tugra:roles:read", "tugra:audit:read"]);
  await inspect(page, info, "role");
  await make("viewer", ["tugra:users:read"]);
  await page.goto(at("roles"));
  await expect(page.getByRole("list", { name: "Roles" })).toContainText("support");
  await inspect(page, info, "roles");
  await page.goto(at("roles?view=permissions"));
  await expect(page.getByText("There are no application permissions yet.")).toBeVisible();
  await inspect(page, info, "permissions");

  await page.goto(at("clients"));
  await page.getByRole("button", { name: "Create client" }).first().click();
  await page.getByLabel("Id", { exact: true }).fill("app");
  await page.getByLabel("Public client").check();
  await page.getByLabel("authorization_code").check();
  await page.getByLabel("openid").check();
  await page.getByLabel("Redirect URIs", { exact: true }).fill(`${info.project.use.baseURL}/cb`);
  await page.getByRole("button", { name: "Create client" }).last().click();
  await expect(page.getByRole("heading", { name: "app", level: 1 })).toBeVisible();
  await inspect(page, info, "client");
  await page.goto(at("clients"));
  await expect(page.getByRole("list", { name: "Clients" })).toContainText("app");
  await inspect(page, info, "clients");
});

test("users are created, an invitation says that there is no email server, and a caller without the audit right does not see the log", async ({ page, browser }, info) => {
  await asAdmin(page);
  await createUser(page, `ann-${suffix}@e2e.test`, "Ann Support", password.ann, "support");
  await inspect(page, info, "user");
  await createUser(page, `bob-${suffix}@e2e.test`, "Bob Plain", password.bob);
  await createUser(page, `cy-${suffix}@e2e.test`, "Cy Viewer", password.cy, "viewer");
  await page.goto(at("users"));
  await expect(page.getByRole("list", { name: "Users" })).toContainText("Cy Viewer");
  await inspect(page, info, "users");
  await page.getByRole("button", { name: "Invite user" }).first().click();
  await page.getByLabel("Email", { exact: true }).fill(`new-${suffix}@e2e.test`);
  await page.getByRole("button", { name: "Send invitation" }).click();
  await expect(page.getByRole("alert")).toContainText("No email server is set up");
  await inspect(page, info, "invite");
  await page.goto(at("users/invitations"));
  await inspect(page, info, "invitations");

  // Cy may read users, but not the audit log: no menu entry, and a plain note at the address.
  const context = await browser.newContext(info.project.use);
  const cy = await context.newPage();
  await panelSignIn(cy, tenant, `cy-${suffix}@e2e.test`, password.cy);
  const menu = cy.getByRole("navigation", { name: "Main" });
  await expect(menu.getByRole("link", { name: "Users" })).toBeVisible();
  await expect(menu.getByRole("link", { name: "Audit log" })).toHaveCount(0);
  await cy.goto("/admin/audit-log");
  await expect(cy.getByText("You do not have the right to read the audit log.")).toBeVisible();
  await expect(cy.getByRole("list", { name: "Audit events" })).toHaveCount(0);
  await inspect(cy, info, "audit-without-right");
  await context.close();
});

test("a second factor is set up at the sign-in, and an administrator resets it", async ({ page, browser }, info) => {
  await asAdmin(page);
  await page.goto(at("settings"));
  const mfa = page.getByRole("region", { name: "MFA policy" });
  await mfa.getByRole("button", { name: "Edit mfa policy" }).click();
  await mfa.getByLabel(/^required/).check();
  await mfa.getByRole("button", { name: "Save policy" }).click();
  await mfa.getByRole("button", { name: "Change policy" }).click();
  await expect(mfa).toContainText("required.");

  // The password alone does not set up the first factor: the sign-in asks for a code that an administrator issues.
  const context = await browser.newContext(info.project.use);
  const ann = await context.newPage();
  await panelSignIn(ann, tenant, `ann-${suffix}@e2e.test`, password.ann);
  await expect(ann.getByLabel("Enrolment code")).toBeVisible();
  await expect(ann.getByRole("button", { name: "Send me a code by email" })).toBeVisible();
  await expect(ann.locator(".secret")).toHaveCount(0);
  await inspect(ann, info, "sign-in-enrol-proof");
  // A wrong code leaves the person where they are.
  await proveEnrolment(ann, "00000000");
  await expect(ann.getByRole("alert")).toContainText("enrolment code is not right");
  await expect(ann.locator(".secret")).toHaveCount(0);
  // No email server is set up, so the code by email is not available: the page says whom to ask.
  await ann.getByRole("button", { name: "Send me a code by email" }).click();
  await expect(ann.getByRole("alert")).toContainText("Ask an administrator");
  await ann.getByRole("button", { name: "Start again" }).click();
  const code = await codeFor(browser, info, at("users"), "Ann Support");
  await panelSignInWithEnrolment(ann, tenant, `ann-${suffix}@e2e.test`, password.ann, code, () => inspect(ann, info, "sign-in-enrol"));
  await expect(ann.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
  await panelSignOut(ann);
  await context.close();

  await page.goto(at("users"));
  await page.getByRole("link", { name: "Ann Support" }).click();
  const factor = page.getByRole("region", { name: "Second factor" });
  await expect(factor).toContainText("Set up");
  await factor.getByRole("button", { name: "Reset second factor" }).click();
  await factor.getByRole("button", { name: "Reset", exact: true }).click();
  await expect(factor).toContainText("Not set up");

  // A user without a factor gets an enrolment code, shown once and not kept by the browser.
  await expect(factor.getByRole("button", { name: "Reset second factor" })).toHaveCount(0);
  const issued = await issueCode(page);
  expect(issued).toMatch(/^\d{8}$/);
  await inspect(page, info, "user-enrolment-code");
  const kept = await page.evaluate(() => JSON.stringify([window.localStorage, window.sessionStorage, document.cookie]));
  expect(kept).not.toContain(issued);
  expect(page.url()).not.toContain(issued);
  await page.reload();
  await expect(page.getByRole("region", { name: "Second factor" })).toContainText("Not set up");
  await expect(page.locator("#enrolment-code")).toHaveCount(0);
});

test("the audit log shows what happened, with filters, paging, details as text and links", async ({ page }, info) => {
  await asAdmin(page);
  // Enough events for a second page: two events for each toggle.
  await page.goto(at("users"));
  await page.getByRole("link", { name: "Bob Plain" }).click();
  const state = page.getByRole("region", { name: "Status" });
  for (let i = 0; i < 20; i++) {
    const suspend = state.getByRole("button", { name: "Suspend" });
    await suspend.click(); // asks first
    await suspend.click();
    await state.getByRole("button", { name: "Activate" }).click();
    await expect(suspend).toBeVisible();
  }

  await page.goto(at("audit-log"));
  const list = page.getByRole("list", { name: "Audit events" });
  await expect(list.getByRole("listitem")).toHaveCount(50);
  await inspect(page, info, "audit-log");
  await page.getByRole("button", { name: "Load more" }).click();
  await expect(list.getByRole("listitem")).not.toHaveCount(50);
  await expect(page.getByRole("button", { name: "Load more" })).toHaveCount(0);

  // A filter is in the address, and a link with it shows the same list.
  await page.getByLabel("Action").fill("user.mfa_reset");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(list.getByRole("listitem")).toHaveCount(1);
  expect(page.url()).toContain("action=user.mfa_reset");
  const reset = list.getByRole("listitem").first();
  await reset.getByRole("button", { name: "user.mfa_reset" }).click();
  await expect(reset).toContainText("Success");
  await expect(reset).toContainText("UTC");
  await expect(reset.getByRole("link", { name: /^user / }).last()).toHaveAttribute("href", /\/admin\/users\//);
  await inspect(page, info, "audit-log-event");
  await page.goto(page.url());
  await expect(page.getByLabel("Action")).toHaveValue("user.mfa_reset");
  await expect(list.getByRole("listitem")).toHaveCount(1);

  // The outcome, behind the same bar, and the filters behind "More filters".
  await page.getByLabel("Action").fill("");
  await page.getByLabel("Outcome").selectOption("failure");
  await page.getByRole("button", { name: "More filters" }).click();
  await page.getByLabel("Target type").fill("no-such-type");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText("No event matches these filters.")).toBeVisible();
  await inspect(page, info, "audit-log-empty");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(list.getByRole("listitem").first()).toBeVisible();

  // A range that ends before it starts is refused on the page.
  await page.getByLabel("From").fill("2030-01-02T00:00");
  await page.getByLabel("To").fill("2030-01-01T00:00");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByRole("alert")).toContainText("must be before");

  // The event whose details hold markup is text: no element is made and no script runs.
  await page.goto(at("audit-log?action=settings.update"));
  const items = list.getByRole("listitem");
  await expect(items.first()).toBeVisible();
  for (const item of await items.all()) await item.getByRole("button").first().click();
  // The details are JSON text, so the quotes are escaped. Both changes of the settings carry the title.
  await expect(list.locator("pre").filter({ hasText: JSON.stringify(markup).slice(1, -1) })).toHaveCount(2);
  await expect(page.locator("main img, main script")).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined();
  expect(await tabStops(page, 1)).toEqual(["Tenant"]);

  // The system realm has its own log, with the failed sign-in of the first test.
  await page.goto("/admin/audit-log?outcome=failure&action=panel.sign_in");
  await expect(list.getByRole("listitem").first()).toContainText("anonymous");
});

test("the built-in pages of the tenant have no violation, and the second factor of a user works there", async ({ page, browser }, info) => {
  const bobCode = await codeFor(browser, info, at("users"), "Bob Plain");
  const origin = info.project.use.baseURL ?? "";
  const verifier = "e2e-" + "x".repeat(50);
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authorize = `/t/${tenant}/authorize?response_type=code&client_id=app&redirect_uri=${encodeURIComponent(`${origin}/cb`)}&scope=openid&state=s&code_challenge=${challenge}&code_challenge_method=S256`;

  await page.goto(authorize);
  await expect(page.getByRole("button", { name: /^sign in$/i })).toBeVisible();
  await inspect(page, info, "builtin-sign-in");
  await page.getByLabel(/email or username/i).fill(`bob-${suffix}@e2e.test`);
  await page.getByLabel(/password/i).fill(password.bob);
  await page.getByRole("button", { name: /^sign in$/i }).click();
  // The password is not enough: the page asks for a code first.
  await expect(page.getByRole("heading", { name: "Confirm that it is you" })).toBeVisible();
  await inspect(page, info, "builtin-mfa-proof");
  await page.getByLabel("Enrolment code").fill("00000000");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("alert")).toContainText("not right");
  await page.getByLabel("Enrolment code").fill(bobCode);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Set up a second factor" })).toBeVisible();
  await inspect(page, info, "builtin-mfa-offer");
  await page.getByRole("button", { name: "Set up" }).click();
  await inspect(page, info, "builtin-mfa-enrol");
  const secret = (await page.locator(".secret").textContent()) ?? "";
  expect(secret.replace(/\s/g, "")).toMatch(/^[A-Z2-7]{16,}$/);
  await page.getByLabel(/code/i).fill(totp(secret));
  await page.getByRole("button", { name: "Confirm" }).click();
  await inspect(page, info, "builtin-mfa-codes");
  await keepPageRecoveryCodes(page);
  await page.waitForURL(/\/cb\?/);

  await page.goto(`/t/${tenant}/account/mfa`);
  await expect(page.getByRole("heading").first()).toBeVisible();
  await inspect(page, info, "builtin-account");

  for (const [name, path] of [
    ["builtin-forgot-password", `/t/${tenant}/forgot-password`],
    ["builtin-reset-password", `/t/${tenant}/reset-password`],
    ["builtin-invitation", `/t/${tenant}/accept-invitation`],
    ["builtin-sign-out", `/t/${tenant}/logout`],
  ] as const) {
    await page.goto(path);
    await expect(page.locator("body")).not.toBeEmpty();
    await inspect(page, info, name);
  }

  // A second sign-in of the same user asks for the code.
  await page.context().clearCookies();
  await page.goto(authorize);
  await page.getByLabel(/email or username/i).fill(`bob-${suffix}@e2e.test`);
  await page.getByLabel(/password/i).fill(password.bob);
  await page.getByRole("button", { name: /^sign in$/i }).click();
  await expect(page.getByLabel(/code/i)).toBeVisible();
  await inspect(page, info, "builtin-mfa-code");
});

test("the code for the first second factor comes by email, in the panel and on the built-in page", async ({ page, browser }, info) => {
  const sink = await startMailSink();
  const mail = (key: string) => `${key}-${suffix}@e2e.test`;
  const context = await browser.newContext(info.project.use);
  try {
    // Dee and Eve may open the panel, and their email address is not verified yet.
    await asAdmin(page);
    const ids: Record<string, string> = {};
    for (const [key, name] of [["dee", "Dee Panel"], ["eve", "Eve Page"]] as const) {
      await createUser(page, mail(key), name, password[key], "viewer");
      ids[key] = /\/users\/([0-9a-f-]{36})/.exec(page.url())?.[1] ?? "";
      expect(ids[key], `the id of ${key} is in the address`).not.toBe("");
    }
    await api(page, "PUT", `/tenants/${tenant}/smtp`, { host: "127.0.0.1", port: sink.port, security: "starttls", from: "no-reply@e2e.test" });

    // The panel. An address that nobody verified gets no email, although a server is set up.
    const dee = await context.newPage();
    const send = dee.getByRole("button", { name: "Send me a code by email" });
    await panelSignIn(dee, tenant, mail("dee"), password.dee);
    await send.click();
    await expect(dee.getByRole("alert")).toContainText("Ask an administrator");
    expect(sink.to(mail("dee"))).toHaveLength(0);
    await dee.getByRole("button", { name: "Start again" }).click();
    // A verified address gets it, and the code sets the factor up.
    await api(page, "PUT", `/tenants/${tenant}/users/${ids.dee}/email-verified`);
    await panelSignIn(dee, tenant, mail("dee"), password.dee);
    await send.click();
    await expect(dee.getByRole("status")).toContainText("A code was sent");
    await proveEnrolment(dee, await sink.code(mail("dee")));
    await expect(dee.getByRole("button", { name: "Turn on and sign in" })).toBeEnabled();
    await dee.getByLabel("Code", { exact: true }).fill(totp(await enrolmentSecret(dee)));
    await dee.getByRole("button", { name: "Turn on and sign in" }).click();
    await keepPanelRecoveryCodes(dee);
    await expect(dee.getByRole("navigation", { name: "Main" })).toBeVisible();
    await panelSignOut(dee);

    // The built-in page. Five wrong codes discard the one that was sent, and a new email brings another.
    await api(page, "PUT", `/tenants/${tenant}/users/${ids.eve}/email-verified`);
    const origin = info.project.use.baseURL ?? "";
    const challenge = createHash("sha256").update("e2e-" + "y".repeat(50)).digest("base64url");
    const eve = await context.newPage();
    await eve.goto(`/t/${tenant}/authorize?response_type=code&client_id=app&redirect_uri=${encodeURIComponent(`${origin}/cb`)}&scope=openid&state=s&code_challenge=${challenge}&code_challenge_method=S256`);
    await eve.getByLabel(/email or username/i).fill(mail("eve"));
    await eve.getByLabel(/password/i).fill(password.eve);
    await eve.getByRole("button", { name: /^sign in$/i }).click();
    await eve.getByRole("button", { name: "Send a code by email" }).click();
    await expect(eve.getByText("A code was sent to your email address")).toBeVisible();
    const first = await sink.code(mail("eve"));
    for (let i = 0; i < 5; i++) {
      await eve.getByLabel("Enrolment code").fill(first === "00000000" ? "11111111" : "00000000");
      await eve.getByRole("button", { name: "Continue" }).click();
      await expect(eve.getByRole("alert")).toContainText("not right");
    }
    await eve.getByLabel("Enrolment code").fill(first);
    await eve.getByRole("button", { name: "Continue" }).click();
    await expect(eve.getByRole("alert")).toContainText("not right");
    await expect(eve.getByRole("heading", { name: "Set up a second factor" })).toHaveCount(0);
    await eve.getByRole("button", { name: "Send a code by email" }).click();
    await eve.getByLabel("Enrolment code").fill(await sink.code(mail("eve"), 1));
    await eve.getByRole("button", { name: "Continue" }).click();
    await eve.getByRole("button", { name: "Set up" }).click();
    await eve.getByLabel(/code/i).fill(totp(await enrolmentSecret(eve)));
    await eve.getByRole("button", { name: "Confirm" }).click();
    await keepPageRecoveryCodes(eve);
    await eve.waitForURL(/\/cb\?/);
  } finally {
    await context.close();
    await sink.close();
    await api(page, "DELETE", `/tenants/${tenant}/smtp`);
  }
});

test("the chosen tenant stays while moving through the menu, and is gone after another sign-in", async ({ page, browser }, info) => {
  const cyCode = await codeFor(browser, info, at("users"), "Cy Viewer");
  await asAdmin(page);
  const picker = page.getByLabel("Tenant", { exact: true });
  await expect(picker).toHaveValue("system");
  await picker.selectOption(tenant);
  await expect(page.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
  await expect(picker).toHaveValue(tenant);

  // Every entry of the menu, by mouse: the address and the picker keep the tenant.
  const menu = page.getByRole("navigation", { name: "Main" });
  for (const entry of ["Roles", "Clients", "Audit log", "Settings", "Users"]) {
    await menu.getByRole("link", { name: entry }).click();
    await expect(page.getByRole("heading", { name: entry, level: 1 })).toBeVisible();
    expect(new URL(page.url()).searchParams.get("tenant"), entry).toBe(tenant);
    await expect(page.getByLabel("Tenant", { exact: true }), entry).toHaveValue(tenant);
  }
  await inspect(page, info, "menu-keeps-tenant");

  // By keyboard: focus a menu link and press Enter.
  await menu.getByRole("link", { name: "Clients" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Clients", level: 1 })).toBeVisible();
  await expect(page.getByLabel("Tenant", { exact: true })).toHaveValue(tenant);
  await expect(page.getByRole("list", { name: "Clients" })).toContainText("app");

  // An address with another tenant wins over the one before, and a reload keeps it.
  await page.goto("/admin/roles?tenant=other-tenant");
  expect(new URL(page.url()).searchParams.get("tenant")).toBe("other-tenant");
  await page.goto(at("roles"));
  await page.reload();
  await expect(page.getByLabel("Tenant", { exact: true })).toHaveValue(tenant);

  // Another sign-in starts clean: no tenant in the address, nothing kept in the browser.
  await panelSignOut(page);
  expect(await page.evaluate(() => JSON.stringify([window.localStorage, window.sessionStorage]))).not.toContain(tenant);
  await asAdmin(page);
  await expect(page.getByLabel("Tenant", { exact: true })).toHaveValue("system");
  await menu.getByRole("link", { name: "Clients" }).click();
  await expect(page.getByLabel("Tenant", { exact: true })).toHaveValue("system");
  expect(new URL(page.url()).searchParams.has("tenant")).toBe(false);
  await panelSignOut(page);

  // A tenant user in the same tab sees their own tenant, whatever was chosen before.
  // The policy of the tenant asks for a second factor by now, so Cy sets one up.
  await panelSignInWithEnrolment(page, tenant, `cy-${suffix}@e2e.test`, password.cy, cyCode);
  await menu.getByRole("link", { name: "Users" }).click();
  expect(new URL(page.url()).searchParams.has("tenant")).toBe(false);
  await expect(page.getByLabel("Tenant", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("list", { name: "Users" })).toContainText("Cy Viewer");
});

test("signing out ends the session", async ({ page }, info) => {
  await asAdmin(page);
  await page.goto("/admin/settings");
  await panelSignOut(page);
  await page.goto("/admin/users");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Main" })).toHaveCount(0);
  await inspect(page, info, "signed-out");
});

/** Nothing sticks out to the right: the page does not scroll sideways. */
async function fitsTheWidth(page: Page): Promise<boolean> {
  return page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth);
}

test("the panel is usable at 375 px and the built-in pages at 320 px", async ({ page }, info) => {
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto("/admin/");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  expect(await fitsTheWidth(page), "sign-in").toBe(true);
  await inspect(page, info, "sign-in-375");

  await panelSignIn(page, "system", admin.login, admin.password);
  // The menu is folded behind a button, and the button opens it.
  const menu = page.getByRole("navigation", { name: "Main" });
  const toggle = page.getByRole("button", { name: "Menu" });
  await expect(toggle).toBeVisible();
  await expect(menu).toBeHidden();
  await expect(toggle).toHaveAttribute("aria-expanded", "false");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-expanded", "true");
  await expect(menu.getByRole("link", { name: "Audit log" })).toBeVisible();
  await expect(page.getByLabel("Tenant", { exact: true })).toBeVisible();
  await inspect(page, info, "menu-375");
  await page.screenshot({ path: info.outputPath("menu-375.png"), fullPage: true });
  await menu.getByRole("link", { name: "Settings" }).click();

  // Every screen of the tenant fits.
  for (const [path, heading] of [["users", "Users"], ["users/invitations", "Users"], ["roles", "Roles"], ["clients", "Clients"], ["audit-log", "Audit log"], ["settings", "Settings"], ["settings?view=smtp", "Settings"]] as const) {
    await page.goto(at(path));
    await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
    await expect(page.getByText("Loading…")).toHaveCount(0);
    expect(await fitsTheWidth(page), path).toBe(true);
    await page.screenshot({ path: info.outputPath(`${path.replace(/[/?=]/g, "-")}-375.png`), fullPage: true });
  }
  await inspect(page, info, "settings-375");

  await page.setViewportSize({ width: 320, height: 640 });
  for (const path of [`/t/${tenant}/forgot-password`, `/t/${tenant}/logout`, `/t/${tenant}/accept-invitation`]) {
    await page.goto(path);
    await expect(page.locator("main")).toBeVisible();
    expect(await fitsTheWidth(page), path).toBe(true);
    await page.screenshot({ path: info.outputPath(`builtin${path.replace(/[^a-z]/g, "-")}-320.png`), fullPage: true });
  }
  await inspect(page, info, "builtin-320");
});
