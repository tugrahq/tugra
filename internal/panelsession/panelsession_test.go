package panelsession

import (
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
)

func service(t testing.TB, publicURL string) *Service {
	t.Helper()
	s, err := NewService(Options{PublicURL: publicURL, CSRFKeys: [][]byte{[]byte("0123456789abcdef0123456789abcdef")}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCookieNameAndPathFollowThePublicURL(t *testing.T) {
	for _, tt := range []struct {
		url, name, path string
		secure          bool
	}{
		{"https://id.example.com", "__Host-tugra_panel", "/", true},
		{"https://id.example.com/", "__Host-tugra_panel", "/", true},
		// A prefix rules out the path /, which __Host- needs.
		{"https://example.com/tugra", "__Secure-tugra_panel", "/tugra/", true},
		// A deployment on plain HTTP at a loopback address cannot set a Secure cookie everywhere.
		{"http://localhost:8080", "tugra_panel", "/", false},
		{"http://127.0.0.1:8080/", "tugra_panel", "/", false},
		// Plain HTTP anywhere else gets a Secure cookie, which a browser then does not keep: the panel does not work, which is the point.
		{"http://id.example.com", "__Host-tugra_panel", "/", true},
	} {
		s := service(t, tt.url)
		c := s.cookie("v", 10)
		if c.Name != tt.name || c.Path != tt.path || c.Secure != tt.secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Domain != "" {
			t.Errorf("%s: %+v", tt.url, c)
		}
	}
	if _, err := NewService(Options{PublicURL: "not a url"}); err == nil {
		t.Error("a bad public URL was accepted")
	}
}

func TestTokensAreOnlyOfTheFormWeMake(t *testing.T) {
	if !validToken(newToken()) {
		t.Error("our own token is refused")
	}
	for _, bad := range []string{"", "x", strings.Repeat("a", 43) + "=", strings.Repeat("a", 44), strings.Repeat("!", 43), newToken() + "\n"} {
		if validToken(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	// A cookie that is not a token never reaches the database.
	s := service(t, "https://id.example.com")
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: s.CookieName(), Value: "junk"})
	if s.token(r) != "" || !s.HasCookie(r) {
		t.Error("junk")
	}
}

func session() Session {
	return Session{ID: pgtype.UUID{Bytes: [16]byte{1, 2, 3}, Valid: true}, Realm: "acme"}
}

func TestVerify(t *testing.T) {
	s := service(t, "https://id.example.com")
	sess := session()
	good := s.CSRFToken(sess)
	other := s.CSRFToken(Session{ID: pgtype.UUID{Bytes: [16]byte{9}, Valid: true}, Realm: "acme"})
	otherRealm := s.CSRFToken(Session{ID: sess.ID, Realm: "globex"})
	for name, tt := range map[string]struct {
		method, site, origin, token string
		want                        bool
	}{
		"read, same origin":               {"GET", "same-origin", "", "", true},
		"read, typed address":             {"GET", "none", "", "", true},
		"read, no metadata":               {"GET", "", "", "", true},
		"read, other site":                {"GET", "cross-site", "", "", false},
		"read, sibling":                   {"GET", "same-site", "", "", false},
		"change, all right":               {"POST", "same-origin", "https://id.example.com", good, true},
		"change, old browser":             {"DELETE", "", "https://id.example.com", good, true},
		"change, no token":                {"POST", "same-origin", "https://id.example.com", "", false},
		"change, token of another":        {"POST", "same-origin", "https://id.example.com", other, false},
		"change, token of another realm":  {"POST", "same-origin", "https://id.example.com", otherRealm, false},
		"change, typed address":           {"POST", "none", "", good, false},
		"change, other origin":            {"POST", "", "https://evil.example", good, false},
		"change, other site":              {"POST", "cross-site", "https://evil.example", good, false},
		"change, sibling host":            {"PUT", "same-site", "https://sibling.example.com", good, false},
		"change, null origin, no fetch":   {"POST", "", "null", good, false},
		"change, no origin information":   {"PUT", "", "", good, false},
		"options needs the token as well": {"OPTIONS", "same-origin", "https://id.example.com", "", false},
	} {
		r := httptest.NewRequest(tt.method, "/api/v1/me", nil)
		for k, v := range map[string]string{"Sec-Fetch-Site": tt.site, "Origin": tt.origin, CSRFHeader: tt.token} {
			if v != "" {
				r.Header.Set(k, v)
			}
		}
		if got := s.Verify(r, sess) == nil; got != tt.want {
			t.Errorf("%s: allowed %v, want %v", name, got, tt.want)
		}
	}
}

func TestTokenIsStableAcrossKeysAndBoundToTheSession(t *testing.T) {
	a := service(t, "https://id.example.com")
	sess := session()
	first := a.CSRFToken(sess)
	if first != a.CSRFToken(Session{ID: sess.ID, Realm: sess.Realm}) || first == a.CSRFToken(Session{ID: pgtype.UUID{Valid: true}, Realm: "acme"}) {
		t.Error("the token is not a function of the session")
	}
	// After a rotation of the key, the token that was issued under the old key still works.
	rotated, err := NewService(Options{PublicURL: "https://id.example.com", CSRFKeys: [][]byte{[]byte("a new key, 32 bytes long......."), []byte("0123456789abcdef0123456789abcdef")}, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set(CSRFHeader, a.CSRFToken(sess))
	if rotated.Verify(r, sess) != nil {
		t.Error("a token of the old key was refused after the rotation")
	}
}

func FuzzVerify(f *testing.F) {
	s := service(f, "https://id.example.com")
	sess := session()
	good := s.CSRFToken(sess)
	f.Add("POST", "same-origin", "https://id.example.com", good)
	f.Add("GET", "none", "", "")
	f.Add("PUT", "", "null", "x")
	f.Fuzz(func(t *testing.T, method, site, origin, token string) {
		if !validMethod(method) {
			t.Skip()
		}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Method = method
		r.Header.Set("Sec-Fetch-Site", site)
		r.Header.Set("Origin", origin)
		r.Header.Set(CSRFHeader, token)
		err := s.Verify(r, sess)
		// Nothing that changes something passes without the token of the session
		// and a request from the origin of Tugra.
		if err == nil && method != http.MethodGet && method != http.MethodHead {
			if token != good || (site != "same-origin" && origin != "https://id.example.com") {
				t.Fatalf("%s %q %q %q accepted", method, site, origin, token)
			}
		}
		// Nothing passes that the browser says is not from this origin.
		if err == nil && site != "" && site != "same-origin" && site != "none" {
			t.Fatalf("site %q accepted", site)
		}
	})
}

func validMethod(m string) bool {
	if m == "" {
		return false
	}
	for _, r := range m {
		if r <= ' ' || r >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", r) {
			return false
		}
	}
	return true
}

func FuzzToken(f *testing.F) {
	f.Add(newToken())
	f.Add("")
	f.Add(strings.Repeat("A", 43))
	f.Fuzz(func(t *testing.T, v string) {
		if !validToken(v) {
			return
		}
		// What passes is exactly 32 bytes in the canonical form, so that the
		// same bytes have no other spelling.
		raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
		if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != v {
			t.Fatalf("%q accepted", v)
		}
	})
}
