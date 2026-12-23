package idp

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testGetter(t *testing.T, h http.Handler) (*fetcher, string) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return newFetcher(srv.Client(), "google", []string{u.Host}, nil), srv.URL
}

func TestFetcherLimits(t *testing.T) {
	big := strings.Repeat("x", 3000)
	f, base := testGetter(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Type", "application/json; charset=UTF-8")
			_, _ = w.Write([]byte(`{"a":1}`))
		case "/vnd":
			w.Header().Set("Content-Type", "application/jwk-set+json")
			_, _ = w.Write([]byte(`{}`))
		case "/html":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`{}`))
		case "/none":
			w.Header()["Content-Type"] = nil
			_, _ = w.Write([]byte(`{}`))
		case "/big":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"a":"` + big + `"}`))
		case "/redirect":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/other-host":
			http.Redirect(w, r, "https://evil.example/", http.StatusFound)
		case "/500":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(500)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	ctx := context.Background()
	if r, err := f.get(ctx, "jwks", base+"/ok", 1000); err != nil || string(r.body) != `{"a":1}` {
		t.Fatalf("ok: %v %v", r, err)
	}
	if _, err := f.get(ctx, "jwks", base+"/vnd", 1000); err != nil {
		t.Fatalf("+json: %v", err)
	}
	for _, p := range []string{"/html", "/none", "/big", "/redirect", "/other-host", "/500"} {
		if _, err := f.get(ctx, "jwks", base+p, 1000); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: err = %v", p, err)
		}
	}
}

func TestFetcherHostAllowlist(t *testing.T) {
	var hits atomic.Int32
	f, base := testGetter(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	for _, u := range []string{
		"https://evil.example/x", "http://" + strings.TrimPrefix(base, "https://") + "/x", base + "@evil.example/x",
		"https://user:pw@" + strings.TrimPrefix(base, "https://") + "/x", "ftp://x/", "/relative", "", "https://",
	} {
		if _, err := f.get(context.Background(), "jwks", u, 100); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%q: err = %v", u, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("a request got through: %d", hits.Load())
	}
}

func TestFetcherObserver(t *testing.T) {
	var got []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	f := newFetcher(srv.Client(), "apple", []string{u.Host}, func(p, e string, d time.Duration) {
		got = append(got, p+"/"+e)
		if d < 0 {
			t.Error("negative duration")
		}
	})
	if _, err := f.get(context.Background(), "jwks", srv.URL, 100); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "apple/jwks" {
		t.Fatalf("observed %v", got)
	}
}

func TestNewClientSettings(t *testing.T) {
	c := NewClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport %T", c.Transport)
	}
	if c.Timeout != 10*time.Second || tr.TLSHandshakeTimeout != 5*time.Second || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("timeout %v, handshake %v, min TLS %x", c.Timeout, tr.TLSHandshakeTimeout, tr.TLSClientConfig.MinVersion)
	}
	if tr.Proxy == nil {
		t.Error("the proxy of the environment is not used")
	}
	if c.CheckRedirect == nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("redirects are followed")
	}
}

func TestHardenedClientKeepsTransportAndLimitsTimeout(t *testing.T) {
	base := &http.Client{Timeout: time.Hour, Transport: http.DefaultTransport}
	h := hardened(base)
	if h.Timeout != 10*time.Second || h.Transport != base.Transport || h.CheckRedirect == nil {
		t.Errorf("%+v", h)
	}
	if base.Timeout != time.Hour {
		t.Error("the caller's client was changed")
	}
	if hardened(nil).Timeout != 10*time.Second {
		t.Error("nil client")
	}
}
