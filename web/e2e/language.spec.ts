// The panel in each language that it has: the sign-in page and the users screen, the switcher and the
// language that the browser asks for.

import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";
import type english from "../src/locales/en.json";
import { admin, inspect } from "./support";

// The expected texts come from the catalogs of the panel. German and French have the longest texts.
function textsOf(locale: string) {
  const lang = locale.slice(0, 2);
  const file = new URL(`../src/locales/${lang}.json`, import.meta.url);
  const t = JSON.parse(readFileSync(file, "utf8")) as typeof english;
  return {
    locale, lang, login: t["signin.email_or_username"], password: t["common.password"], signIn: t["common.sign_in"],
    wrong: t["api.the_email_or_username_or"], menu: t["common.main"], heading: t["common.users"],
    entries: [t["common.users"], t["common.roles"], t["common.clients"], t["common.audit_log"], t["common.settings"]],
    create: t["common.create_user"], signOut: t["common.sign_out"],
  };
}

const texts = ["en-US", "tr-TR", "de-DE", "fr-FR", "ru-RU", "zh-CN", "ja-JP"].map(textsOf);

for (const text of texts) {
  test.describe(`a browser that asks for ${text.locale}`, () => {
    test.use({ locale: text.locale });

    test("has the sign-in page and the users screen in its language", async ({ page }, info) => {
      await page.goto("/admin/");
      await expect(page.locator("html")).toHaveAttribute("lang", text.lang);
      await page.getByLabel(text.login).fill(admin.login);
      await page.getByLabel(text.password, { exact: true }).fill("not-the-password");
      await page.getByRole("button", { name: text.signIn, exact: true }).click();
      await expect(page.getByRole("alert")).toContainText(text.wrong);
      await inspect(page, info, `sign-in-${text.lang}`);

      await page.getByLabel(text.password, { exact: true }).fill(admin.password);
      await page.getByRole("button", { name: text.signIn, exact: true }).click();
      await expect(page.getByRole("navigation", { name: text.menu }).getByRole("link")).toHaveText(text.entries);
      await expect(page.getByRole("heading", { name: text.heading, level: 1 })).toBeVisible();
      await expect(page.getByRole("button", { name: text.create }).first()).toBeVisible();
      await expect(page.getByRole("button", { name: text.signOut })).toBeVisible();
      await inspect(page, info, `users-${text.lang}`);
    });
  });
}

test("the switcher changes the language of the panel, and the browser keeps it", async ({ page }) => {
  await page.goto("/admin/");
  await page.getByLabel("Email or username").fill(admin.login);
  await page.getByLabel("Password", { exact: true }).fill(admin.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByLabel("Language").selectOption("tr");
  await expect(page.getByRole("heading", { name: "Kullanıcılar", level: 1 })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "tr");
  await page.reload();
  await expect(page.getByRole("heading", { name: "Kullanıcılar", level: 1 })).toBeVisible();
  await page.getByLabel("Dil").selectOption("en");
  await expect(page.getByRole("heading", { name: "Users", level: 1 })).toBeVisible();
});
