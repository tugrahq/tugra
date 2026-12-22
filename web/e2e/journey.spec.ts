// The browser part of the quick start in README.md, the way a new person does it:
// sign in to the panel as the first administrator, make a tenant, a user and a
// client with a secret. The commands before and after are the blocks of the
// README, run by scripts/docs/run.py quickstart; this test is the step between
// them. It reads the README too: every name that the README shows in bold
// (a button, a menu entry) must be one that this test used, and the other way
// round, so a change of the text or of the screens breaks it until both agree.
//
//   TUGRA_JOURNEY_DIR     the directory of the compose example, with its .env
//   TUGRA_JOURNEY_OUT     a file for CLIENT_SECRET, USER_EMAIL and USER_PASSWORD
//   TUGRA_JOURNEY_README  the README of the checkout

import { expect, test } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";

const need = (name: string): string => {
  const v = process.env[name];
  if (v === undefined || v === "") throw new Error(`${name} is not set`);
  return v;
};

function dotenv(file: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of readFileSync(file, "utf8").split("\n")) {
    const m = /^([A-Z_]+)=(.*)$/.exec(line);
    if (m !== null) out[m[1]!] = m[2]!;
  }
  return out;
}

/** The names in bold in the quick start of the README: what the reader is told to click. */
function boldNames(readme: string): string[] {
  const start = readme.indexOf("## Quick start");
  expect(start, "the README has a Quick start").toBeGreaterThanOrEqual(0);
  const end = readme.indexOf("\n## ", start + 1);
  const section = readme.slice(start, end < 0 ? undefined : end);
  return [...section.matchAll(/\*\*([^*]+)\*\*/g)].map((m) => m[1]!);
}

test("a new person follows the quick start in the panel", async ({ page }) => {
  const env = dotenv(`${need("TUGRA_JOURNEY_DIR")}/.env`);
  const email = "ada@acme.test";
  const password = `${randomBytes(15).toString("base64url")}-Aa1`;
  const used = new Set<string>();
  /** A name from the README. Using it here is how the test shows that it follows the README. */
  const name = (n: string): string => (used.add(n), n);

  // Step 1: open the panel and sign in with the administrator of .env.
  await page.goto("/admin/");
  await page.getByLabel("Email or username").fill(env.TUGRA_ADMIN_EMAIL ?? "");
  await page.getByLabel("Password").fill(env.TUGRA_ADMIN_PASSWORD ?? "");
  await page.getByRole("button", { name: "Sign in" }).click();
  const menu = page.getByRole("navigation", { name: "Main" });
  await expect(menu).toBeVisible();

  // Step 2: Settings, Tenants, Create tenant.
  await menu.getByRole("link", { name: name("Settings") }).click();
  await page.getByRole("navigation", { name: "Settings views" }).getByRole("link", { name: name("Tenants") }).click();
  await page.getByRole("button", { name: name("Create tenant") }).first().click();
  await page.getByLabel("Id", { exact: true }).fill("acme");
  await page.getByLabel("Name").fill("Acme");
  await page.getByRole("button", { name: "Create tenant" }).last().click();
  await expect(page.getByRole("list", { name: "Tenants" })).toContainText("acme");

  // Step 3: Users, the list Tenant, Create user.
  await menu.getByRole("link", { name: name("Users") }).click();
  await page.getByLabel(name("Tenant"), { exact: true }).selectOption("acme");
  await page.getByRole("button", { name: name("Create user") }).first().click();
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Create user" }).last().click();
  // The page of the new user, which the panel opens when the server has made the
  // user. The heading of the list is there before that, and a click on the next
  // menu entry then ends the request that makes the user, or the page of the
  // user replaces the screen of the next step.
  await expect(page.getByRole("heading", { name: email, level: 1 })).toBeVisible();

  // Step 4: Clients, the list Tenant, Create client with the grant direct_sign_in, Add secret.
  await menu.getByRole("link", { name: name("Clients") }).click();
  await page.getByLabel("Tenant", { exact: true }).selectOption("acme");
  await page.getByRole("button", { name: name("Create client") }).first().click();
  await page.getByLabel("Id", { exact: true }).fill("backend");
  await page.getByLabel("direct_sign_in").check();
  await page.getByRole("button", { name: "Create client" }).last().click();
  await expect(page.getByRole("heading", { name: "backend", level: 1 })).toBeVisible();
  await page.getByRole("button", { name: name("Add secret") }).click();
  const secret = await page.getByLabel("New client secret").inputValue();
  expect(secret.length).toBeGreaterThanOrEqual(32);

  // The README and the test agree on what is clicked.
  const byName = (a: string, b: string) => a.localeCompare(b);
  const bold = [...new Set(boldNames(readFileSync(need("TUGRA_JOURNEY_README"), "utf8")))];
  expect([...used].sort(byName), "the names in bold in the README, and the ones used here").toEqual(bold.sort(byName));

  // What the README tells the reader to set before the last command.
  writeFileSync(need("TUGRA_JOURNEY_OUT"), `CLIENT_SECRET='${secret}'\nUSER_EMAIL='${email}'\nUSER_PASSWORD='${password}'\n`, { mode: 0o600 });
});
