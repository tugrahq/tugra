package i18n

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	pluralSuffix = regexp.MustCompile(`_(zero|one|two|few|many|other)$`)
	placeholder  = regexp.MustCompile(`\{[a-z_]+\}`)
)

// families groups the keys of a catalog without their plural suffix, with the
// placeholders that their texts hold.
func families(texts map[string]string) map[string][]string {
	out := map[string][]string{}
	for key, text := range texts {
		base := pluralSuffix.ReplaceAllString(key, "")
		out[base] = append(out[base], placeholder.FindAllString(text, -1)...)
		slices.Sort(out[base])
		out[base] = slices.Compact(out[base])
	}
	return out
}

func TestEveryCatalogHasEveryMessageOfEnglish(t *testing.T) {
	if !Valid("tr") {
		t.Fatal("there is no Turkish catalog")
	}
	english := families(Catalog(Default))
	for _, locale := range Supported() {
		texts := Catalog(locale)
		got := families(texts)
		for key, want := range english {
			have, ok := got[key]
			if !ok {
				t.Errorf("%s: %s is missing", locale, key)
				continue
			}
			if !slices.Equal(have, want) {
				t.Errorf("%s: %s has the placeholders %v, English has %v", locale, key, have, want)
			}
		}
		for key := range got {
			if _, ok := english[key]; !ok {
				t.Errorf("%s: %s is not in English", locale, key)
			}
		}
		for key, text := range texts {
			if strings.TrimSpace(text) == "" {
				t.Errorf("%s: %s is empty", locale, key)
			}
			if base := pluralSuffix.ReplaceAllString(key, ""); base != key && texts[base+"_other"] == "" {
				t.Errorf("%s: %s has no %s_other", locale, key, base)
			}
		}
	}
}

// used is a key as the code names it: in i18n.M, in M of this package, in a
// template, or as the name of a notice. A name that ends in a dot or an
// underscore is the start of a key that the code puts together.
var used = regexp.MustCompile(`(?:\bM\(|\{\{(?:[a-z]+ )?t |\(t )"([a-z0-9_.]+)"`)

func TestEveryMessageOfTheCodeIsInTheCatalogAndTheOtherWayRound(t *testing.T) {
	english := families(Catalog(Default))
	var source strings.Builder
	for _, root := range []string{"..", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".html") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			data, err := os.ReadFile(path)
			source.Write(data)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	code := source.String()
	var prefixes []string
	for _, m := range used.FindAllStringSubmatch(code, -1) {
		key := m[1]
		if strings.HasSuffix(key, ".") || strings.HasSuffix(key, "_") {
			prefixes = append(prefixes, key)
			continue
		}
		if _, ok := english[key]; !ok {
			t.Errorf("%s is used and not in the catalog", key)
		}
	}
	notices := regexp.MustCompile(`\bnotice\("([a-z_]+)"\)`).FindAllStringSubmatch(code, -1)
	for _, m := range notices {
		for _, part := range []string{"subject", "text"} {
			key := "notice." + m[1] + "." + part
			if _, ok := english[key]; !ok {
				t.Errorf("%s is used and not in the catalog", key)
			}
			prefixes = append(prefixes, key)
		}
	}
	for key := range english {
		if strings.Contains(code, `"`+key+`"`) || slices.ContainsFunc(prefixes, func(p string) bool { return strings.HasPrefix(key, p) }) {
			continue
		}
		t.Errorf("%s is in the catalog and not used", key)
	}
}

func TestText(t *testing.T) {
	catalogs["xx"] = map[string]string{"common.continue": "Weiter"}
	supported = append(supported, "xx")
	t.Cleanup(func() {
		delete(catalogs, "xx")
		supported = supported[:len(supported)-1]
	})
	for _, c := range []struct {
		locale string
		msg    Msg
		want   string
	}{
		{"xx", M("common.continue"), "Weiter"},
		{"xx", M("common.password"), "Password"},
		{"nl", M("common.password"), "Password"},
		{"tr", M("common.password"), "Parola"},
		{"en", M("no.such.key"), ""},
		{"en", nil, ""},
		{"en", M("codes.low", "count", 1), "You have only 1 recovery code left."},
		{"en", M("codes.low", "count", 2), "You have only 2 recovery codes left."},
		// A value is text: its braces are not filled in, and a message in it is
		// in the same language.
		{"en", M("mail.enrol.code", "code", "{code}{other}"), "{code}{other}"},
		{"tr", M("mail.enrol.code", "code", M("common.password")), "Parola"},
	} {
		if got := Text(c.locale, c.msg); got != c.want {
			t.Errorf("Text(%s, %v) = %q, want %q", c.locale, c.msg, got, c.want)
		}
	}
	when := time.Date(2026, 3, 5, 14, 7, 0, 0, time.UTC)
	for locale, month := range map[string]string{"de": "März", "en": "March", "es": "marzo", "fr": "mars", "pt": "março", "ru": "марта", "tr": "Mart", "zh": "3月", "ja": "3月"} {
		if got := value(locale, when); !strings.Contains(got, month) || !strings.Contains(got, "14:07") {
			t.Errorf("%s: %q", locale, got)
		}
	}
}

func TestFromRequest(t *testing.T) {
	for _, c := range []struct{ query, cookie, header, want string }{
		{"", "", "", ""},
		{"", "", "tr-TR,tr;q=0.9,en;q=0.8", "tr"},
		{"", "", "nl,en;q=0.5,tr;q=0.7", "tr"},
		{"", "", "pt-BR,pt;q=0.9,en;q=0.8", "pt"},
		{"", "", "es-419", "es"},
		{"", "", "tr;q=0", ""},
		{"", "en", "tr", "en"},
		{"", "", "zh-CN,zh;q=0.9", "zh"},
		{"", "", "zh-Hans-HK", "zh"},
		{"", "", "zh-TW,zh;q=0.9,ja;q=0.8", "ja"},
		{"", "", "zh-Hant", ""},
		{"", "", "zh-HK,zh-CN;q=0.8", "zh"},
		{"?ui_locales=zh-MO+zh+ru-RU", "", "", "ru"},
		{"?ui_locales=tr", "en", "en", "tr"},
		{"?ui_locales=nl-BE+tr-TR+en", "", "", "tr"},
		{"?ui_locales=fr-CA+en", "", "", "fr"},
		{"?ui_locales=nl", "tr", "", "tr"},
		{"", "../../x", "tr", "tr"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/"+c.query, nil)
		if c.cookie != "" {
			r.Header.Set("Cookie", CookieName+"="+c.cookie)
		}
		r.Header.Set("Accept-Language", c.header)
		if got := FromRequest(r); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func TestSetCookieTakesOnlyALanguageOfTheCatalogs(t *testing.T) {
	w := httptest.NewRecorder()
	SetCookie(w, "tr; Domain=evil.example", true)
	if len(w.Result().Cookies()) != 0 {
		t.Error("a value outside the catalogs was kept")
	}
	w = httptest.NewRecorder()
	SetCookie(w, "tr", true)
	if c := w.Result().Cookies(); len(c) != 1 || c[0].Value != "tr" || !c[0].Secure {
		t.Errorf("%+v", c)
	}
}

func FuzzMatchAcceptLanguage(f *testing.F) {
	for _, seed := range []string{"", "tr-TR,tr;q=0.9", "*;q=0.1", "en;q=x", "tr-u-nu-latn", strings.Repeat("a-", 600)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		if l := MatchAcceptLanguage(header); l != "" && !Valid(l) {
			t.Fatalf("%q gave %q", header, l)
		}
	})
}

func FuzzMatchUILocales(f *testing.F) {
	for _, seed := range []string{"", "tr-TR en", "  ", "TR", "-tr", strings.Repeat("x ", 600)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if l := MatchUILocales(value); l != "" && !Valid(l) {
			t.Fatalf("%q gave %q", value, l)
		}
	})
}
