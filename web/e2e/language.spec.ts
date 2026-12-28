// The panel in each language that it has: the sign-in page and the users screen, the switcher and the
// language that the browser asks for.

import { expect, test } from "@playwright/test";
import { admin, inspect } from "./support";

const texts = [
  {
    locale: "en-US", lang: "en", login: "Email or username", password: "Password", signIn: "Sign in",
    wrong: "not right", menu: "Main", entries: ["Users", "Roles", "Clients", "Audit log", "Settings"],
    heading: "Users", create: "Create user", language: "Language", signOut: "Sign out",
  },
  {
    locale: "tr-TR", lang: "tr", login: "E-posta veya kullanıcı adı", password: "Parola", signIn: "Oturum aç",
    wrong: "hatalı", menu: "Ana menü", entries: ["Kullanıcılar", "Roller", "İstemciler", "Denetim günlüğü", "Ayarlar"],
    heading: "Kullanıcılar", create: "Kullanıcı oluştur", language: "Dil", signOut: "Oturumu kapat",
  },
  // German and French have the longest texts.
  {
    locale: "de-DE", lang: "de", login: "E-Mail oder Benutzername", password: "Passwort", signIn: "Anmelden",
    wrong: "nicht richtig", menu: "Hauptmenü", entries: ["Benutzer", "Rollen", "Clients", "Audit-Protokoll", "Einstellungen"],
    heading: "Benutzer", create: "Benutzer erstellen", language: "Sprache", signOut: "Abmelden",
  },
  {
    locale: "fr-FR", lang: "fr", login: "E-mail ou nom d’utilisateur", password: "Mot de passe", signIn: "Se connecter",
    wrong: "incorrect", menu: "Principal", entries: ["Utilisateurs", "Rôles", "Clients", "Journal d’audit", "Réglages"],
    heading: "Utilisateurs", create: "Créer un utilisateur", language: "Langue", signOut: "Se déconnecter",
  },
] as const;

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
      await expect(page.getByRole("navigation", { name: text.menu }).getByRole("link")).toHaveText([...text.entries]);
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
