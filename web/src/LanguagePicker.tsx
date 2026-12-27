import { languages, locale, setLocale, t } from "./i18n";
import { Select } from "./ui";

/** The language of the panel and of the built-in pages in this browser. The choice reloads the page. */
export function LanguagePicker() {
  return (
    <Select aria-label={t("language.label")} value={locale} onChange={(e) => setLocale(e.target.value)}>
      {languages.map((l) => (
        <option key={l.code} value={l.code} lang={l.code}>
          {l.name}
        </option>
      ))}
    </Select>
  );
}
