# Languages

The built-in pages and the emails come in English and Turkish. English is the source of every message and the fallback: a message that a language does not have is shown in English, never as a key.

## Which language a page is in

A page takes the first of these that names a language that Tugra has:

1. `ui_locales` of the authorization request, or of the address of a page (`?ui_locales=tr`). Tags are separated by spaces, the preferred one first, and `tr-TR` counts as `tr`. Tugra keeps the choice in the cookie `tugra_lang`, so the pages that follow are in the same language.
2. The cookie `tugra_lang`.
3. The `Accept-Language` header of the browser.
4. The default of the tenant.
5. English.

The discovery document lists the languages in `ui_locales_supported`.

## Emails and text messages

A message to a user is in the language of the user: the one that the last browser sign-in asked for (with `ui_locales`, the cookie or `Accept-Language`). Without one, it is in the default of the tenant. A test message is in the default of the tenant.

Answers of the API are not translated: error codes and `error_description` stay as they are.

## The default of a tenant

The setting `default_locale` (`en` by default) has the same name in the [configuration file](../declarative-config.md) and in the [management API](../management-api.md). A request of the API that leaves it out keeps the current value.

```yaml
version: 1
tenants:
  - id: acme
    settings:
      default_locale: tr
```

## Adding a language

A language is one file, with no code change.

1. Copy `internal/i18n/locales/en.json` to a file named after the language tag, such as `de.json`. The name is the two or three letter code of the language, without a region.
2. Translate the values. Do not translate the keys or the names in braces, such as `{provider}`.
3. A message with a count has one key per plural form that the language needs (`_one`, `_two`, `_few`, `_many`, `_zero`), and always `_other`. The forms of each language are those of the [Unicode CLDR](https://www.unicode.org/cldr/charts/latest/supplemental/language_plural_rules.html).
4. Run `go test ./internal/i18n`. It fails on a missing or unknown key, and on a placeholder that does not match English.

A message is text, never markup: a page or an email escapes it.
