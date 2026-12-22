package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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

func FuzzAuditFilter(f *testing.F) {
	for _, seed := range []string{"", "action=user.sign_in", "from=2026-01-01T00:00:00Z&to=2026-02-01T00:00:00Z", "outcome=denied", "actor_id=%00", "from=0000-01-01T00:00:00Z", "action=a&action=b", "x=1", "to=%ff"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		q, err := url.ParseQuery(raw)
		if err != nil {
			return
		}
		got, err := auditFilterOf(q)
		if err != nil {
			if !errors.Is(err, directory.ErrInvalid) {
				t.Fatalf("a bad filter is not reported as invalid: %v", err)
			}
			return
		}
		// What is accepted is what PostgreSQL takes, and nothing was dropped.
		for _, s := range []string{got.Action, got.Outcome, got.ActorID, got.TargetType, got.TargetID} {
			if !utf8.ValidString(s) || strings.ContainsRune(s, 0) || utf8.RuneCountInString(s) > maxFilterText {
				t.Fatalf("accepted %q", s)
			}
		}
		for name, set := range map[string]bool{"from": !got.From.IsZero(), "to": !got.To.IsZero(), "action": got.Action != "", "outcome": got.Outcome != "",
			"actor_id": got.ActorID != "", "target_type": got.TargetType != "", "target_id": got.TargetID != ""} {
			if q.Has(name) && !set {
				t.Fatalf("%s was given and is not applied", name)
			}
		}
		if !got.From.IsZero() && !got.To.IsZero() && !got.From.Before(got.To) {
			t.Fatalf("an empty range was accepted")
		}
		for name := range q {
			if name != "limit" && name != "after" && !slices.ContainsFunc(auditFilters, func(p queryParam) bool { return p.name == name }) {
				t.Fatalf("accepted the parameter %q", name)
			}
		}
	})
}
