// Helpers of the browser tests: the one-time code of an authenticator app, a
// sign-in, and the check that every screen gets (axe, a picture, focus).

import { createHmac, randomBytes } from "node:crypto";
import AxeBuilder from "@axe-core/playwright";
import { expect, type Browser, type Page, type TestInfo } from "@playwright/test";

export const admin = { login: process.env.TUGRA_E2E_ADMIN ?? "", password: process.env.TUGRA_E2E_ADMIN_PASSWORD ?? "" };

/** A password for a test user. It is made for the run, and the users go away with the database. */
export function newPassword(): string {
  return `${randomBytes(15).toString("base64url")}-Aa1`;
}

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** The code that an authenticator app shows for a key (RFC 6238: SHA-1, 30 seconds, 6 digits). */
export function totp(secret: string, at = Date.now()): string {
  let bits = "";
  for (const c of secret.replace(/[\s=]/g, "").toUpperCase()) {
    bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  }
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => Number.parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const h = createHmac("sha1", key).update(counter).digest();
  const o = h[h.length - 1]! & 0xf;
  const n = ((h[o]! & 0x7f) << 24) | (h[o + 1]! << 16) | (h[o + 2]! << 8) | h[o + 3]!;
  return String(n % 1_000_000).padStart(6, "0");
}

/** Signs in to the panel of a realm: `system`, or a tenant id. A second step is left to the caller. */
export async function panelSignIn(page: Page, realm: string, login: string, password: string): Promise<void> {
  await page.goto(realm === "system" ? "/admin/" : `/admin/t/${realm}`);
  await page.getByLabel("Email or username").fill(login);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

export async function panelSignOut(page: Page): Promise<void> {
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  // The panel shows the sign-in page at once and then navigates to its address. A navigation of the
  // test during that second step is cancelled in WebKit, so wait for the sign-in address.
  await page.waitForURL(/\/admin\/(t\/[^/?#]+)?\/?(\?.*)?$/);
  await page.waitForLoadState("load");
}

/**
 * The check that every screen gets: no serious or critical violation of axe, in
 * the colour scheme of the project, and a picture for the artifacts of the run
 * (to compare when the brand changes).
 */
export async function inspect(page: Page, info: TestInfo, name: string): Promise<void> {
  const result = await new AxeBuilder({ page }).analyze();
  // A scan that checked nothing would pass for the wrong reason.
  expect(result.passes.length, `axe ran on ${name}`).toBeGreaterThan(5);
  const bad = result.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  expect(
    bad.map((v) => `${v.id} (${v.impact}): ${v.help}, on ${v.nodes.map((n) => n.target.join(" ")).slice(0, 3).join("; ")}`),
    `accessibility of ${name}`,
  ).toEqual([]);
  await page.screenshot({ path: info.outputPath(`screens/${info.project.name}-${name}.png`), fullPage: true });
}

/** The name of what has the focus: its label, or its text. */
async function focusName(page: Page): Promise<string> {
  return page.evaluate(() => {
    const el = document.activeElement as (HTMLElement & { labels?: NodeListOf<HTMLLabelElement> }) | null;
    if (el === null || el === document.body) return "";
    const label = el.getAttribute("aria-label") ?? el.labels?.[0]?.textContent ?? el.textContent ?? "";
    return label.trim().replace(/\s+/g, " ");
  });
}

/** Whether the element in focus has a visible mark: an outline or a shadow. */
export async function focusIsVisible(page: Page): Promise<boolean> {
  return page.evaluate(() => {
    const el = document.activeElement;
    if (el === null || el === document.body) return false;
    const s = getComputedStyle(el);
    return (s.outlineStyle !== "none" && Number.parseFloat(s.outlineWidth) >= 2) || s.boxShadow !== "none";
  });
}

/** Presses Tab `count` times from the top of the page, and returns the name of each stop. Every stop must show its focus. */
export async function tabStops(page: Page, count: number): Promise<string[]> {
  // Where the next Tab starts depends on the browser. Chromium starts after a click on the page, and
  // keeps the start at an element that lost the focus; Firefox starts after the element that was
  // clicked, but follows the selection. So click at the top left, then put the selection at the top
  // of the page: both start at the top, and the test checks the page and not the browser.
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
  await page.locator("body").click({ position: { x: 1, y: 1 } });
  await page.evaluate(() => {
    const selection = document.getSelection();
    selection?.removeAllRanges();
    const range = document.createRange();
    range.setStart(document.body, 0);
    range.collapse(true);
    selection?.addRange(range);
  });
  const stops: string[] = [];
  for (let i = 0; i < count; i++) {
    await page.keyboard.press("Tab");
    expect(await focusIsVisible(page), `focus is visible at stop ${i + 1} (${await focusName(page)})`).toBe(true);
    stops.push(await focusName(page));
  }
  return stops;
}

/** Signs in as the first administrator and waits for the panel. */
export async function asAdmin(page: Page): Promise<void> {
  await panelSignIn(page, "system", admin.login, admin.password);
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
}

/** The secret of the key on the set-up page, which the person would type into the app. */
export async function enrolmentSecret(page: Page): Promise<string> {
  const text = (await page.locator(".secret").textContent()) ?? "";
  expect(text.replace(/\s/g, "")).toMatch(/^[A-Z2-7]{16,}$/);
  return text;
}

/** On the page of a user without a second factor, issues an enrolment code and returns its digits. */
export async function issueCode(page: Page): Promise<string> {
  const factor = page.getByRole("region", { name: "Second factor" });
  await factor.getByRole("button", { name: "Enrolment code" }).click();
  await factor.getByRole("button", { name: "Issue code" }).click();
  const field = factor.locator("#enrolment-code");
  await expect(field).toHaveValue(/^\d{4} \d{4}$/);
  return (await field.inputValue()).replace(/\s/g, "");
}

/** Signs in as the first administrator in a context of its own, and issues a code for the user whose name is on the list at `usersUrl`. */
export async function codeFor(browser: Browser, info: TestInfo, usersUrl: string, name: string): Promise<string> {
  const context = await browser.newContext(info.project.use);
  try {
    const page = await context.newPage();
    await asAdmin(page);
    await page.goto(usersUrl);
    await page.getByRole("link", { name }).click();
    return await issueCode(page);
  } finally {
    await context.close();
  }
}

/** The page that asks for the enrolment code before the set-up of the first factor: types the code and goes on. */
export async function proveEnrolment(page: Page, code: string): Promise<void> {
  await expect(page.getByLabel("Enrolment code")).toBeVisible();
  await page.getByLabel("Enrolment code").fill(code);
  await page.getByRole("button", { name: "Continue" }).click();
}

/** The panel shows the recovery codes of a new factor once, then goes on when the person says so. Returns the codes. */
export async function keepPanelRecoveryCodes(page: Page): Promise<string[]> {
  const list = page.getByRole("list", { name: "Recovery codes" });
  await expect(list).toBeVisible();
  const codes = await list.getByRole("listitem").allTextContents();
  expect(codes).toHaveLength(10);
  for (const c of codes) {
    expect(c).toMatch(/^[a-z2-9]{5}-[a-z2-9]{5}$/);
  }
  await page.getByRole("button", { name: "I saved them" }).click();
  return codes;
}

/** The built-in page shows the recovery codes of a new factor once, before the sign-in goes on. */
export async function keepPageRecoveryCodes(page: Page): Promise<string[]> {
  await expect(page.getByRole("heading", { name: "Save your recovery codes" })).toBeVisible();
  const codes = await page.locator("ul.codes li").allTextContents();
  expect(codes).toHaveLength(10);
  await page.getByRole("button", { name: "I saved them" }).click();
  return codes;
}

/** Signs in to the panel of a tenant whose policy asks for a second factor, and sets one up with the code of an administrator. Returns its key. */
export async function panelSignInWithEnrolment(page: Page, realm: string, login: string, password: string, code: string, onSetUp?: () => Promise<void>): Promise<string> {
  await panelSignIn(page, realm, login, password);
  await proveEnrolment(page, code);
  await expect(page.getByRole("button", { name: "Turn on and sign in" })).toBeEnabled();
  await onSetUp?.();
  const secret = await enrolmentSecret(page);
  await page.getByLabel("Code", { exact: true }).fill(totp(secret));
  await page.getByRole("button", { name: "Turn on and sign in" }).click();
  await keepPanelRecoveryCodes(page);
  await expect(page.getByRole("navigation", { name: "Main" })).toBeVisible();
  return secret;
}

/**
 * Calls the management API with the session of the page: its cookie, and its token against cross-site
 * requests. It checks for a status below 300 and returns the JSON of the answer, `{}` for 204.
 */
export async function call(page: Page, method: "GET" | "POST" | "PUT" | "DELETE", path: string, data?: object): Promise<Record<string, any>> {
  const session = (await (await page.request.get("/api/v1/panel/session")).json()) as { csrf_token: string };
  const response = await page.request.fetch(`/api/v1${path}`, {
    method,
    data,
    headers: { "X-CSRF-Token": session.csrf_token, Origin: new URL(page.url()).origin },
  });
  expect(response.status(), `${method} ${path}`).toBeLessThan(300);
  return response.status() === 204 ? {} : ((await response.json()) as Record<string, any>);
}

/** As `call`, for a change that has no answer to read. */
export async function api(page: Page, method: "PUT" | "DELETE", path: string, data?: object): Promise<void> {
  await call(page, method, path, data);
}
