// SPDX-License-Identifier: Apache-2.0

package backend_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
