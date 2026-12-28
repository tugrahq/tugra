package login_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func header(name, value string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set(name, value) }
}

func (f *fixture) locale(t *testing.T) string {
	t.Helper()
	var l string
	if err := f.pool.QueryRow(context.Background(), `SELECT locale FROM users WHERE id = $1`, f.ada.ID).Scan(&l); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestSignInPageIsInTheLanguageOfTheBrowserAndThenOfTheTenant(t *testing.T) {
	f := newFixture(t)
	id := f.request(t, "acme", "")
	want := func(res response, lang, heading string) {
		t.Helper()
		if !strings.Contains(res.body, `<html lang="`+lang+`">`) || !strings.Contains(res.body, "<h1>"+heading+"</h1>") {
			t.Errorf("want %s %q:\n%s", lang, heading, res.body)
		}
	}
	want(f.get(t, "acme", id), "en", "Sign in")
	want(f.get(t, "acme", id, header("Accept-Language", "tr-TR,tr;q=0.9")), "tr", "Oturum aç")

	// ui_locales wins over the header, and is kept for the pages that follow.
	res := f.get(t, "acme", id, header("Accept-Language", "en"), func(r *http.Request) { r.URL.RawQuery += "&ui_locales=tr" })
	if res.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", res.StatusCode, res.body)
	}
	f.exec(t, `UPDATE tenants SET default_locale = 'tr' WHERE id = 'acme'`)
	want(f.get(t, "acme", id), "tr", "Oturum aç")
	want(f.get(t, "acme", id, header("Accept-Language", "en")), "en", "Sign in")
	want(f.get(t, "globex", f.request(t, "globex", "")), "en", "Sign in")
}

func TestSignInKeepsTheLanguageThatTheBrowserAskedFor(t *testing.T) {
	f := newFixture(t)
	signIn := func(mods ...func(*http.Request)) {
		t.Helper()
		form := f.form(t, "acme", f.request(t, "acme", ""), "ada@acme.com", password)
		if res := f.post(t, "acme", form, mods...); res.StatusCode != http.StatusSeeOther {
			t.Fatalf("%d %s", res.StatusCode, res.body)
		}
	}
	signIn()
	if got := f.locale(t); got != "" {
		t.Errorf("no language was asked for, kept %q", got)
	}
	signIn(header("Accept-Language", "tr"))
	if got := f.locale(t); got != "tr" {
		t.Errorf("kept %q", got)
	}
	// A value that no catalog has is never kept, and keeps what is there.
	signIn(withCookie(&http.Cookie{Name: "tugra_lang", Value: "xx"}))
	if got := f.locale(t); got != "tr" {
		t.Errorf("kept %q", got)
	}
}

func TestAWrongPasswordIsToldInTurkish(t *testing.T) {
	f := newFixture(t)
	form := f.form(t, "acme", f.request(t, "acme", ""), "ada@acme.com", "not the password")
	res := f.post(t, "acme", form, header("Accept-Language", "tr"))
	if !strings.Contains(res.body, `lang="tr"`) || strings.Contains(res.body, "Sign in") || strings.Contains(res.body, "signin.") {
		t.Errorf("%s", res.body)
	}
}

func TestTheAccountPageJoinsTextWithThePunctuationOfTheLanguage(t *testing.T) {
	f := newFixture(t)
	f.policy(t, "optional")
	f.exec(t, `UPDATE tenants SET default_locale = 'zh' WHERE id = 'acme'`)
	cookie := f.browser(t)
	body := f.homePage(t, cookie).body
	if !strings.Contains(body, `</a>。</p>`) || !strings.Contains(body, "，") {
		t.Errorf("no Chinese punctuation:\n%s", body)
	}
	if strings.Contains(body, `</a>.</p>`) {
		t.Errorf("a Latin full stop:\n%s", body)
	}
}
