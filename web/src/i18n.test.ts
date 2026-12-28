import { readdirSync, readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { catalogs, pickLocale, translate, tx } from "./i18n";

const en = catalogs.en ?? {};
const plural = /_(zero|one|two|few|many|other)$/;
const base = (key: string) => key.replace(plural, "");
const placeholders = (text: string) => [...new Set(text.match(/\{[a-z_]+\}/g))].sort();

test("every catalog has every key of the English one, with the same placeholders", () => {
  expect(Object.keys(catalogs)).toContain("tr");
  for (const [code, texts] of Object.entries(catalogs)) {
    const missing = Object.keys(en).filter((key) => (texts[key] ?? "") === "");
    expect(missing, `keys that ${code} lacks`).toEqual([]);
    for (const [key, text] of Object.entries(texts)) {
      // A language may have plural forms that English has no use for.
      const source = en[key] ?? (plural.test(key) ? en[`${base(key)}_other`] : undefined);
      expect(source, `${code}: ${key} is not in en`).toBeDefined();
      expect(placeholders(text), `${code}: ${key}`).toEqual(placeholders(source ?? ""));
    }
  }
});

const sources = readdirSync(new URL(".", import.meta.url))
  .filter((file) => /\.tsx?$/.test(file) && !/\.test\./.test(file))
  .map((file) => readFileSync(new URL(file, import.meta.url), "utf8"))
  .join("\n");

test("every key that the panel asks for is in the English catalog, and every key of it is used", () => {
  const keys = [...new Set(Object.keys(en).map(base))];
  // A key is written out, or starts with a fixed part: t(`auditlog.outcome_${...}`).
  const written = new Set([...sources.matchAll(/["']([a-z0-9]+\.[a-z0-9_]+)["']/g)].map((m) => m[1] ?? ""));
  const prefixes = [...sources.matchAll(/`([a-z0-9]+\.[a-z0-9_]*)\$\{/g)].map((m) => m[1] ?? "");
  const asked = [...sources.matchAll(/\b(?:t|tx)\(\s*(?:[a-z]+ === "[a-z]+" \? )?"([^"]+)"(?: : "([^"]+)")?/g)].flatMap((m) => m.slice(1)).filter((key) => key !== undefined);
  expect(asked.length).toBeGreaterThan(300);
  expect(asked.filter((key) => !keys.includes(key))).toEqual([]);
  expect(keys.filter((key) => !written.has(key) && !prefixes.some((p) => key.startsWith(p)) && key !== "language.name")).toEqual([]);
});

test("the cookie picks the language, then the browser, else English, and only one that there is", () => {
  expect(pickLocale("a=1; tugra_lang=tr", ["en-US"])).toBe("tr");
  expect(pickLocale("tugra_lang=xx", ["nl-NL", "tr-TR"])).toBe("tr");
  expect(pickLocale("", ["pt-BR"])).toBe("pt");
  expect(pickLocale("", ["zh-CN", "zh"])).toBe("zh");
  expect(pickLocale("", ["zh-Hans-HK"])).toBe("zh");
  // Traditional Chinese is not there: the next language counts, and the bare "zh" after it too.
  expect(pickLocale("", ["zh-TW", "zh", "ja-JP"])).toBe("ja");
  expect(pickLocale("", ["zh-Hant"])).toBe("en");
  expect(pickLocale("tugra_lang=__proto__", ["constructor"])).toBe("en");
  expect(pickLocale("", [])).toBe("en");
});

test("a text has its values, its plural form and an English fallback, and is never its key", () => {
  expect(translate("tr", "common.sign_in")).toBe("Oturum aç");
  expect(translate("en", "common.minutes", { count: 1 })).toBe("1 minute");
  expect(translate("en", "common.minutes", { count: 2 })).toBe("2 minutes");
  expect(translate("tr", "common.minutes", { count: 2 })).toBe("2 dakika");
  expect(translate("nl", "common.sign_in")).toBe("Sign in");
  // French and Portuguese have the form "one" for zero, and Spanish, French and Portuguese "many" for a million.
  expect(translate("fr", "common.days", { count: 0 })).toBe("0 jour");
  expect(translate("es", "common.days", { count: 1000000 })).toBe("1000000 de días");
  expect(translate("en", "no.such_key")).toBe("");
  expect(translate("en", "signin.sign_in_to", { realm: "{count}" })).toBe("Sign in to {count}");
  expect(tx("providers.intro", {}, { guide: "G" })).toContain("G");
});
