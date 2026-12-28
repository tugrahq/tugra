// The messages of the panel: one file per language in locales, a flat object of
// key and text, with English as the source and the fallback. A new language is
// one new file (docs/guides/languages.md). The panel needs no library for this:
// a lookup, {name} placeholders and the plural rules of Intl.

const files = import.meta.glob<Record<string, string>>("./locales/*.json", { eager: true, import: "default" });

export const catalogs: Record<string, Record<string, string>> = Object.fromEntries(
  Object.entries(files).map(([path, texts]) => [path.slice("./locales/".length, -".json".length), texts]),
);

/** The cookie that keeps the language of a browser, shared with the built-in pages. */
const cookieName = "tugra_lang";

/** The language of the cookie, else of the browser, else English. Only a language that has a catalog. */
export function pickLocale(cookie: string, languages: readonly string[]): string {
  const known = (tag: string) => Object.hasOwn(catalogs, tag);
  const kept = cookie.split(";").map((part) => part.trim().split("=")).find(([name]) => name === cookieName)?.[1];
  if (kept !== undefined && known(kept)) {
    return kept;
  }
  // There is no Traditional Chinese: a browser that asks for it gets its next language, not the
  // Simplified one, also not by the bare "zh" that it adds after it. The server does the same.
  let traditional = false;
  for (const tag of languages) {
    const [base = "", ...rest] = tag.toLowerCase().split("-");
    if (base === "zh" && !rest.includes("hans") && rest.some((part) => ["hant", "tw", "hk", "mo"].includes(part))) {
      traditional = true;
    } else if (!(traditional && base === "zh" && rest.length === 0) && known(base)) {
      return base;
    }
  }
  return "en";
}

/** The language of the panel. It changes only with a reload, so a text may be taken when a module loads. */
export const locale = pickLocale(typeof document === "undefined" ? "" : document.cookie, typeof document === "undefined" ? [] : navigator.languages);

/** The locale for dates and numbers. English keeps the regional habits of the browser. */
export const formats = locale === "en" ? undefined : locale;

export const languages: { code: string; name: string }[] = Object.keys(catalogs)
  .sort((a, b) => a.localeCompare(b))
  .map((code) => ({ code, name: catalogs[code]?.["language.name"] ?? code }));

/**
 * A title as it reads inside a sentence: in lower case, except in German, which writes its nouns with a capital,
 * and in Chinese and Japanese, which have no case, so only the names in Latin letters would change.
 */
export const inSentence = (text: string): string => (["de", "ja", "zh"].includes(locale) ? text : text.toLocaleLowerCase(locale));

export function setLocale(code: string): void {
  if (!Object.hasOwn(catalogs, code)) {
    return;
  }
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${cookieName}=${code}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
  window.location.reload();
}

/**
 * The text of a key in the language of the panel, plain text with {name} filled in. A count picks the plural form.
 * A key that the language lacks has the English text, and one that no catalog has gives "".
 */
export function translate(code: string, key: string, params: Record<string, string | number> = {}): string {
  const form = typeof params.count === "number" ? new Intl.PluralRules(code).select(params.count) : "";
  const find = (texts: Record<string, string> | undefined) => (form === "" ? undefined : texts?.[`${key}_${form}`] ?? texts?.[`${key}_other`]) ?? texts?.[key];
  const text = find(catalogs[code]) ?? find(catalogs.en) ?? "";
  // One pass: braces in a value stay as they are.
  return text.replace(/\{([a-z_]+)\}/g, (whole, name: string) => (Object.hasOwn(params, name) ? String(params[name]) : whole));
}

export const t = (key: string, params?: Record<string, string | number>): string => translate(locale, key, params);

/** As t, with an element in place of a placeholder, for a sentence with a link or a name in it. */
export function tx<T>(key: string, params: Record<string, string | number>, parts: Record<string, T>): (string | T)[] {
  return t(key, params)
    .split(/(\{[a-z_]+\})/)
    .map((piece) => parts[piece.slice(1, -1)] ?? piece);
}

if (typeof document !== "undefined") {
  document.documentElement.lang = locale;
}
