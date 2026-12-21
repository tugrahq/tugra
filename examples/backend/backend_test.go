// SPDX-License-Identifier: Apache-2.0

package backend_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/tugrahq/tugra/examples/backend"
)

type issuer struct {
	key     *rsa.PrivateKey
	kid     string
	fetches atomic.Int32
	server  *httptest.Server
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	i := &issuer{key: key, kid: "k1"}
	i.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i.fetches.Add(1)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &i.key.PublicKey, KeyID: i.kid, Algorithm: "RS256", Use: "sig"}}})
	}))
	t.Cleanup(i.server.Close)
	return i
}

func (i *issuer) token(t *testing.T, typ, kid string, claims jwt.Claims) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: i.key}, opts)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Claims(map[string]any{"permissions": []string{"invoice:read"}}).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerify(t *testing.T) {
	i := newIssuer(t)
	b := backend.New(backend.Config{Issuer: i.server.URL, ClientID: "backend", Audience: "backend"})
	now := time.Now()
	good := jwt.Claims{Issuer: i.server.URL, Subject: "u1", Audience: jwt.Audience{"backend"}, IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute))}
	with := func(f func(*jwt.Claims)) jwt.Claims { c := good; f(&c); return c }

	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := (&issuer{key: other, kid: "k1"}).token(t, "at+jwt", "k1", good)

	for name, c := range map[string]struct {
		token string
		ok    bool
	}{
		"valid":              {i.token(t, "at+jwt", "k1", good), true},
		"type in upper case": {i.token(t, "AT+JWT", "k1", good), true},
		"an ID token":        {i.token(t, "JWT", "k1", good), false},
		"no type":            {i.token(t, "", "k1", good), false},
		"another issuer":     {i.token(t, "at+jwt", "k1", with(func(c *jwt.Claims) { c.Issuer = "https://evil.example" })), false},
		"another audience":   {i.token(t, "at+jwt", "k1", with(func(c *jwt.Claims) { c.Audience = jwt.Audience{"billing"} })), false},
		"expired":            {i.token(t, "at+jwt", "k1", with(func(c *jwt.Claims) { c.Expiry = jwt.NewNumericDate(now.Add(-time.Hour)) })), false},
		"no expiry":          {i.token(t, "at+jwt", "k1", with(func(c *jwt.Claims) { c.Expiry = nil })), false},
		"no subject":         {i.token(t, "at+jwt", "k1", with(func(c *jwt.Claims) { c.Subject = "" })), false},
		"not yet valid":      {i.token(t, "at+jwt", "k1", with(func(c *jwt.Claims) { c.NotBefore = jwt.NewNumericDate(now.Add(time.Hour)) })), false},
		"another key":        {forged, false},
		"an unknown key id":  {i.token(t, "at+jwt", "k2", good), false},
		"garbage":            {"a.b.c", false},
	} {
		claims, err := b.Verify(context.Background(), c.token)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
		if err == nil && (claims.Subject != "u1" || len(claims.Permissions) != 1) {
			t.Errorf("%s: %+v", name, claims)
		}
	}
}

func TestAnUnsignedOrSymmetricTokenIsRefused(t *testing.T) {
	i := newIssuer(t)
	b := backend.New(backend.Config{Issuer: i.server.URL, Audience: "backend"})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}, (&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := jwt.Signed(signer).Claims(jwt.Claims{Issuer: i.server.URL, Subject: "u", Audience: jwt.Audience{"backend"}, Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute))}).Serialize()
	if _, err := b.Verify(context.Background(), raw); err == nil {
		t.Error("an HS256 token was accepted")
	}
}

func TestKeysAreCachedAndNotFetchedOnEveryUnknownID(t *testing.T) {
	i := newIssuer(t)
	b := backend.New(backend.Config{Issuer: i.server.URL, Audience: "backend"})
	now := time.Now()
	c := jwt.Claims{Issuer: i.server.URL, Subject: "u", Audience: jwt.Audience{"backend"}, Expiry: jwt.NewNumericDate(now.Add(time.Minute))}
	for range 5 {
		if _, err := b.Verify(context.Background(), i.token(t, "at+jwt", "k1", c)); err != nil {
			t.Fatal(err)
		}
	}
	for range 20 {
		_, _ = b.Verify(context.Background(), i.token(t, "at+jwt", "nope", c))
	}
	if n := i.fetches.Load(); n != 1 {
		t.Errorf("the keys were fetched %d times", n)
	}
}

func TestLoginWithASecondFactor(t *testing.T) {
	var paths []string
	tugra := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch {
		case r.URL.Path == "/sign-in" && in["password"] == "right":
			_, _ = w.Write([]byte(`{"status":"mfa_required","challenge":"c1","expires_in":300}`))
		case r.URL.Path == "/sign-in" && in["password"] == "enrol":
			_, _ = w.Write([]byte(`{"status":"mfa_enrollment_required","challenge":"c2"}`))
		case r.URL.Path == "/sign-in/mfa" && in["code"] == "123456":
			_, _ = w.Write([]byte(`{"status":"authenticated","access_token":"tok","expires_in":600}`))
		case r.URL.Path == "/sign-in/mfa":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_code"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_credentials"}`))
		}
	}))
	t.Cleanup(tugra.Close)
	app := httptest.NewServer(backend.New(backend.Config{Issuer: tugra.URL, ClientID: "backend", ClientSecret: "s"}).Handler())
	t.Cleanup(app.Close)

	post := func(path, body string) (int, map[string]any) {
		t.Helper()
		res, err := http.Post(app.URL+path, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}
	if code, out := post("/login", `{"login":"ada","password":"right"}`); code != 200 || out["status"] != "mfa_required" || out["challenge"] != "c1" || out["access_token"] != nil {
		t.Errorf("first step: %d %v", code, out)
	}
	if code, out := post("/login/mfa", `{"challenge":"c1","code":"000000"}`); code != 401 || out["error"] != "invalid_code" {
		t.Errorf("wrong code: %d %v", code, out)
	}
	if code, out := post("/login/mfa", `{"challenge":"c1","code":"123456"}`); code != 200 || out["access_token"] != "tok" {
		t.Errorf("second step: %d %v", code, out)
	}
	// A step that the example does not have is a failure.
	if code, out := post("/login", `{"login":"ada","password":"enrol"}`); code != 401 || out["error"] != "invalid_credentials" || out["challenge"] != nil {
		t.Errorf("enrollment: %d %v", code, out)
	}
}
