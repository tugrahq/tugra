// Package i18n holds the message catalogs of the built-in pages and the
// emails. There is one JSON file per language in locales: a flat object of key
// and text. English (en) is the source and the fallback. A new language is one
// new file, with no code change (docs/guides/languages.md).
//
// A text has placeholders like {name}. It is plain text: whoever shows it
// escapes it. A message with a count has one text per plural category of the
// language, in keys that end in _zero, _one, _two, _few, _many or _other.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/feature/plural"
	"golang.org/x/text/language"
)

// Default is the source language and the fallback of every other one.
const Default = "en"

// maxHeader is how much of Accept-Language or ui_locales is read.
const maxHeader = 500

//go:embed locales/*.json
var files embed.FS

var catalogs = load()

var supported = func() []string {
	list := []string{Default}
	for l := range catalogs {
		if l != Default {
			list = append(list, l)
		}
	}
	slices.Sort(list[1:])
	return list
}()

func load() map[string]map[string]string {
	entries, err := files.ReadDir("locales")
	if err != nil {
		panic(err)
	}
	out := map[string]map[string]string{}
	for _, e := range entries {
		data, err := files.ReadFile(path.Join("locales", e.Name()))
		if err != nil {
			panic(err)
		}
		var texts map[string]string
		if err := json.Unmarshal(data, &texts); err != nil {
			panic(fmt.Sprintf("i18n: %s: %v", e.Name(), err))
		}
		out[strings.TrimSuffix(e.Name(), ".json")] = texts
	}
	return out
}

// Supported returns the languages that have a catalog, English first.
func Supported() []string { return slices.Clone(supported) }

// Valid reports whether locale has a catalog.
func Valid(locale string) bool { return slices.Contains(supported, locale) }

// Catalog returns the texts of a language. It is for tests.
func Catalog(locale string) map[string]string { return catalogs[locale] }

// match returns the catalog of a language tag such as tr-TR, or "".
func match(tag string) string {
	base, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(tag)), "-")
	if Valid(base) {
		return base
	}
	return ""
}

// MatchUILocales returns the first supported language of an ui_locales
// parameter (OpenID Connect Core, section 3.1.2.1): tags separated by spaces,
// the preferred one first. It returns "" if none is supported.
func MatchUILocales(value string) string {
	return first(strings.Fields(value[:min(len(value), maxHeader)]))
}

// first returns the language of the first tag that has a catalog, or "". There
// is no Traditional Chinese: a request for it goes on to the next preference,
// and so does the bare "zh" that a browser adds after it.
func first(tags []string) string {
	traditionalSeen := false
	for _, tag := range tags {
		switch {
		case traditional(tag):
			traditionalSeen = true
		case traditionalSeen && strings.EqualFold(tag, "zh"):
		default:
			if l := match(tag); l != "" {
				return l
			}
		}
	}
	return ""
}

// traditional reports whether tag asks for Chinese in the Traditional script:
// by its script, or by a region that writes it and no script that says otherwise.
func traditional(tag string) bool {
	parts := strings.Split(strings.ToLower(tag), "-")
	if parts[0] != "zh" || slices.Contains(parts, "hans") {
		return false
	}
	return slices.ContainsFunc(parts[1:], func(p string) bool { return p == "hant" || p == "tw" || p == "hk" || p == "mo" })
}

// MatchAcceptLanguage returns the supported language that an Accept-Language
// header prefers, or "".
func MatchAcceptLanguage(header string) string {
	tags, weights, err := language.ParseAcceptLanguage(header[:min(len(header), maxHeader)])
	if err != nil {
		return ""
	}
	var wanted []string
	for i, tag := range tags { // ordered by weight
		if weights[i] > 0 {
			wanted = append(wanted, tag.String())
		}
	}
	return first(wanted)
}

// Msg is a message that is not yet in a language: a key, then pairs of
// placeholder name and value. A value can be a string, a number, a time.Time or
// a Msg. The pair "count" picks the plural form. The empty Msg is no message,
// and is false in a template.
type Msg []any

// M returns the message of key with the pairs of name and value in args.
func M(key string, args ...any) Msg { return append(Msg{key}, args...) }

// Key returns the key of the message, "" for the empty one.
func (m Msg) Key() string {
	if len(m) == 0 {
		return ""
	}
	key, _ := m[0].(string)
	return key
}

// String is the English text, so that a message that is printed where the
// language was forgotten is never a list with its key.
func (m Msg) String() string { return Text(Default, m) }

// Text returns m in the language locale. A key that the language lacks has the
// English text, and one that no catalog has gives "": the person never sees a
// key.
func Text(locale string, m Msg) string {
	key := m.Key()
	if key == "" {
		return ""
	}
	if !Valid(locale) {
		locale = Default
	}
	var pairs []string
	count, counted := 0, false
	for i := 1; i+1 < len(m); i += 2 {
		name := fmt.Sprint(m[i])
		if name == "count" {
			if n, ok := toInt(m[i+1]); ok {
				count, counted = n, true
			}
		}
		pairs = append(pairs, "{"+name+"}", value(locale, m[i+1]))
	}
	text, ok := lookup(locale, key, count, counted)
	if !ok {
		return ""
	}
	if len(pairs) == 0 {
		return text
	}
	// One pass: braces in a value stay as they are.
	return strings.NewReplacer(pairs...).Replace(text)
}

func lookup(locale, key string, count int, counted bool) (string, bool) {
	for _, l := range []string{locale, Default} {
		texts := catalogs[l]
		if counted {
			if text, ok := texts[key+"_"+category(l, count)]; ok {
				return text, true
			}
			if text, ok := texts[key+"_other"]; ok {
				return text, true
			}
		}
		if text, ok := texts[key]; ok {
			return text, true
		}
	}
	return "", false
}

var categories = map[plural.Form]string{plural.Zero: "zero", plural.One: "one", plural.Two: "two", plural.Few: "few", plural.Many: "many", plural.Other: "other"}

// category returns the plural category of an integer in a language.
func category(locale string, n int) string {
	if n < 0 {
		n = -n
	}
	return categories[plural.Cardinal.MatchPlural(language.Make(locale), n, 0, 0, 0, 0)]
}

func toInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int32:
		return int(n), true
	case int64:
		return int(n), true
	}
	return 0, false
}

func value(locale string, v any) string {
	switch v := v.(type) {
	case Msg:
		return Text(locale, v)
	case time.Time:
		t := v.UTC()
		return Text(locale, M("date.datetime_utc", "day", t.Day(), "month", M("date.month."+strconv.Itoa(int(t.Month()))), "year", t.Year(), "time", t.Format("15:04")))
	}
	return fmt.Sprint(v)
}
