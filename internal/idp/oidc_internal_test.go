package idp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/tugrahq/tugra/internal/egress"
)

func jwksDoc(t *testing.T, keys ...jose.JSONWebKey) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOIDCKeyRules(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey := testKeys[0]

	ks, err := parseKeys(jwksDoc(t,
		jose.JSONWebKey{Key: rsaKey, KeyID: "rsa", Use: "sig"},
		jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "ec", Use: "sig"},
		jose.JSONWebKey{Key: &ec384.PublicKey, KeyID: "p384", Use: "sig"},
		jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "ec-rs", Algorithm: "RS256"},
		jose.JSONWebKey{Key: rsaKey, KeyID: "rsa-es", Algorithm: "ES256"},
		jose.JSONWebKey{Key: rsaKey, KeyID: "rsa-384", Algorithm: "RS384"},
		jose.JSONWebKey{Key: rsaKey, KeyID: "enc", Use: "enc"},
		jose.JSONWebKey{Key: rsaKey, KeyID: "ps", Algorithm: "PS256"},
	), oidcKeys)
	if err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"rsa", "ec", "ps"} {
		if ks.keys[kid] == nil {
			t.Errorf("key %q is missing", kid)
		}
	}
	for _, kid := range []string{"p384", "ec-rs", "rsa-es", "rsa-384", "enc"} {
		if ks.keys[kid] != nil {
			t.Errorf("key %q is kept", kid)
		}
	}
	if ks.algs["ps"] != jose.PS256 {
		t.Errorf("the algorithm of a key is not kept: %v", ks.algs)
	}

	// Google and Apple take RSA keys only.
	fixed, err := parseKeys(jwksDoc(t, jose.JSONWebKey{Key: rsaKey, KeyID: "rsa"}, jose.JSONWebKey{Key: &ec.PublicKey, KeyID: "ec"}), fixedKeys)
	if err != nil || len(fixed.keys) != 1 || fixed.keys["rsa"] == nil {
		t.Fatalf("fixed keys = %v, %v", fixed.keys, err)
	}
}

func TestOIDCKeyCountIsCapped(t *testing.T) {
	make := func(n int) []byte {
		var keys []jose.JSONWebKey
		for i := range n {
			keys = append(keys, jose.JSONWebKey{Key: testKeys[0], KeyID: fmt.Sprintf("k%03d", i)})
		}
		return jwksDoc(t, keys...)
	}
	if ks, err := parseKeys(make(100), oidcKeys); err != nil || len(ks.keys) != 100 {
		t.Fatalf("100 keys: %d, %v", len(ks.keys), err)
	}
	if _, err := parseKeys(make(101), oidcKeys); err == nil || egress.ClassOf(err) != egress.BadResponse {
		t.Fatalf("101 keys: %v", err)
	}
}

func TestOIDCCacheTimeOfKeys(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"":                time.Minute * 15,
		"max-age=5":       time.Minute,
		"max-age=300":     5 * time.Minute,
		"max-age=999999":  time.Hour,
		"no-cache":        time.Minute,
		"public, max-age": 15 * time.Minute,
	} {
		h := http.Header{}
		if in != "" {
			h.Set("Cache-Control", in)
		}
		if got := ttlWith(h, oidcKeys); got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

func TestOIDCIssuersAreCapped(t *testing.T) {
	o := NewOIDC(OIDCOptions{})
	for i := range maxIssuerCache + 50 {
		o.issuer(fmt.Sprintf("https://idp%d.example.com", i))
	}
	if len(o.issuers) != maxIssuerCache || len(o.order) != maxIssuerCache {
		t.Fatalf("%d issuers kept", len(o.issuers))
	}
	if _, ok := o.issuers["https://idp0.example.com"]; ok {
		t.Error("the oldest issuer is still there")
	}
	if _, ok := o.issuers[fmt.Sprintf("https://idp%d.example.com", maxIssuerCache+49)]; !ok {
		t.Error("the newest issuer is not there")
	}
	// A failing provider is not tried again at once.
	_, err := o.Provider(context.Background(), "x", "https://idp7.example.invalid", nil)
	if err == nil {
		t.Fatal("no error")
	}
	e := o.issuer("https://idp7.example.invalid")
	if _, again := e.discovery(context.Background()); again == nil || e.lastTry.IsZero() {
		t.Fatal("the failure is not remembered")
	}
}

func FuzzParseDiscovery(f *testing.F) {
	const issuer = "https://idp.example.com/realms/test"
	for _, s := range []string{
		``, `{}`, `[]`, `null`,
		`{"issuer":"` + issuer + `","authorization_endpoint":"https://idp.example.com/a","token_endpoint":"https://idp.example.com/t","jwks_uri":"https://idp.example.com/k"}`,
		`{"issuer":"` + issuer + `","authorization_endpoint":"http://10.0.0.1/a","token_endpoint":"https://idp.example.com/t","jwks_uri":"https://idp.example.com/k"}`,
		`{"issuer":"` + issuer + `/","authorization_endpoint":"https://idp.example.com/a","token_endpoint":"https://idp.example.com/t","jwks_uri":"https://idp.example.com/k"}`,
		`{"issuer":"` + issuer + `","authorization_endpoint":"https://u:p@idp.example.com/a","token_endpoint":"https://idp.example.com/t","jwks_uri":"https://idp.example.com/k","token_endpoint_auth_methods_supported":["client_secret_post"]}`,
		`{"issuer":"` + issuer + `","authorization_endpoint":"https://idp.example.com/a","token_endpoint":"https://idp.example.com:8443/t","jwks_uri":"https://idp.example.com/k","token_endpoint_auth_methods_supported":["none"]}`,
		`{"issuer":"` + issuer + `","issuer":"x"}`,
		`{"issuer":"` + issuer + `","authorization_endpoint":"httpS://0","token_endpoint":"HTTPS://idp.example.com/t","jwks_uri":"https://idp.example.com/k"}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, doc []byte) {
		d, err := parseDiscovery(doc, issuer, egress.Options{})
		if err != nil {
			return
		}
		if d.Issuer != issuer {
			t.Fatalf("issuer %q accepted", d.Issuer)
		}
		for _, u := range []string{d.Authorization, d.Token, d.JWKS} {
			if err := egress.CheckURL(u, egress.Options{}); err != nil || !hasHTTPSScheme(u) {
				t.Fatalf("endpoint %q accepted: %v", u, err)
			}
		}
		if d.AuthMethod != authBasic && d.AuthMethod != authPost {
			t.Fatalf("method %q", d.AuthMethod)
		}
	})
}

// hasHTTPSScheme reports whether the URL uses https. A scheme has no case.
func hasHTTPSScheme(u string) bool {
	return len(u) >= len("https://") && strings.EqualFold(u[:len("https://")], "https://")
}
