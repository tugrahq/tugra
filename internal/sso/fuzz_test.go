package sso

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func FuzzToken(f *testing.F) {
	good := newToken()
	for _, seed := range []string{good, good[:len(good)-1], good + "=", "", "A", "////", "\x00", "-_-_", string(make([]byte, 64))} {
		f.Add(seed)
	}
	cookies, err := NewCookies("https://id.example.com")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, value string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: cookies.Name(), Value: value})
		token := cookies.Token(r)
		// Whatever is accepted has the exact form of a token.
		if token != "" && !validToken(token) {
			t.Fatalf("Token accepted %q as %q", value, token)
		}
	})
}

func FuzzNewCookies(f *testing.F) {
	for _, seed := range []string{"https://id.example.com", "http://localhost:8080", "http://[::1]:8080/base/", "ftp://x", "", "//x", "http://", "https://a b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, publicURL string) {
		cookies, err := NewCookies(publicURL)
		if err != nil {
			return
		}
		if p := cookies.Path("acme"); len(p) < len("/t/acme") || p[len(p)-len("/t/acme"):] != "/t/acme" {
			t.Fatalf("path %q for %q", p, publicURL)
		}
	})
}
