package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/directory"
)

func FuzzDecode(f *testing.F) {
	for _, seed := range []string{
		`{"id":"acme","name":"Acme"}`,
		`{"id":"acme","unknown":1}`,
		`{"id":"acme"} {"id":"b"}`,
		`{"id":"acme"} x`,
		`{"email":"a@b.c","metadata":{"a":{"b":[1,2,{"c":null}]}},"password":"p"}`,
		`{"permissions":["a:b"]}`, `{"permissions":null}`, `{"id":`, ``, `null`, `[]`, `"s"`,
		`{"metadata":{"a":1e999}}`, `{"name":"\ud800"}`, "{\"name\":\"\x00\"}",
	} {
		f.Add(seed, "application/json")
	}
	f.Add(`{}`, "text/plain")
	f.Add(`{}`, "application/json; charset=\x00")
	f.Fuzz(func(t *testing.T, body, contentType string) {
		newCall := func() *call {
			r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
			r.Header.Set("Content-Type", contentType)
			return &call{w: httptest.NewRecorder(), r: r}
		}
		check := func(err error) {
			if err != nil && !errors.Is(err, directory.ErrInvalid) {
				t.Fatalf("a bad body is not reported as invalid: %v", err)
			}
		}
		_, err := decode[tenantInput](newCall())
		check(err)
		_, err = decode[createUserBody](newCall())
		check(err)
		_, err = decode[roleInput](newCall())
		check(err)
		_, err = decode[settingsBody](newCall())
		check(err)
	})
}

func FuzzSearchText(f *testing.F) {
	for _, seed := range []string{"ada", " ada ", "%", "_", `\`, "a\x00b", "\xff", strings.Repeat("é", 101), "' OR 1=1 --", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, q string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.URL.RawQuery = url.Values{"q": {q}}.Encode()
		got, err := (&call{r: r}).searchOf()
		if err != nil {
			if !errors.Is(err, directory.ErrInvalid) {
				t.Fatalf("a bad text is not reported as invalid: %v", err)
			}
			return
		}
		// What is accepted is what PostgreSQL takes: valid text without NUL.
		if !utf8.ValidString(got) || strings.ContainsRune(got, 0) || utf8.RuneCountInString(got) > maxSearch || got != strings.TrimSpace(got) {
			t.Fatalf("accepted %q", got)
		}
	})
}
