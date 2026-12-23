package idp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func p8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func TestAppleClientSecret(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cfg := ClientConfig{ClientID: "com.example.web", TeamID: "TEAM123456", KeyID: "KEY1234567", PrivateKey: p8(t, key)}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	secret, err := newAppleSecretMaker().secret(cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.ParseSigned(secret, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if got := tok.Headers[0].KeyID; got != "KEY1234567" {
		t.Errorf("kid = %q", got)
	}
	var c jwt.Claims
	if err := tok.Claims(&key.PublicKey, &c); err != nil {
		t.Fatalf("signature does not verify with the public key: %v", err)
	}
	if c.Issuer != "TEAM123456" || c.Subject != "com.example.web" || len(c.Audience) != 1 || c.Audience[0] != "https://appleid.apple.com" {
		t.Errorf("claims = %+v", c)
	}
	if !c.IssuedAt.Time().Equal(now) || !c.Expiry.Time().Equal(now.Add(30*time.Minute)) {
		t.Errorf("iat = %v, exp = %v", c.IssuedAt.Time(), c.Expiry.Time())
	}
}

func TestAppleClientSecretIsCachedForAWhileOnly(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cfg := ClientConfig{ClientID: "c", TeamID: "T", KeyID: "K", PrivateKey: p8(t, key)}
	m := newAppleSecretMaker()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	first, _ := m.secret(cfg, now)
	again, _ := m.secret(cfg, now.Add(5*time.Minute))
	if first != again {
		t.Error("a secret that is 5 minutes old must be reused")
	}
	later, _ := m.secret(cfg, now.Add(16*time.Minute))
	if later == first {
		t.Error("a secret that is 16 minutes old must be replaced: it would expire during a request")
	}
	other := cfg
	other.TeamID = "T2"
	if s, _ := m.secret(other, now); s == first {
		t.Error("another team id must not share the cache entry")
	}
}

func TestAppleClientSecretCacheIsBoundedAndSafe(t *testing.T) {
	m := newAppleSecretMaker()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pemKey := p8(t, key)
	now := time.Now()
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cfg := ClientConfig{ClientID: strings.Repeat("c", i%100+1), TeamID: "T", KeyID: "K", PrivateKey: pemKey}
			if _, err := m.secret(cfg, now); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := m.size(); n > maxAppleSecrets {
		t.Fatalf("cache holds %d entries", n)
	}
}

func TestParsePrivateKey(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	ecDER, _ := x509.MarshalECPrivateKey(p256)
	for name, tc := range map[string]struct {
		in []byte
		ok bool
	}{
		"p256 pkcs8":      {p8(t, p256), true},
		"p384":            {p8(t, p384), false},
		"rsa":             {p8(t, rsaKey), false},
		"sec1 ec key":     {pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER}), false},
		"empty":           {nil, false},
		"not pem":         {[]byte("hello"), false},
		"bad der":         {pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}), false},
		"public key only": {pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1}}), false},
	} {
		err := ValidatePrivateKey(tc.in)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrInvalidKey)) {
			t.Errorf("%s: err = %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "hello") {
			t.Errorf("%s: the error repeats the input", name)
		}
	}
}

func TestAppleClientSecretNeedsAllFields(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := ClientConfig{ClientID: "c", TeamID: "T", KeyID: "K", PrivateKey: p8(t, key)}
	for name, mod := range map[string]func(*ClientConfig){
		"client id": func(c *ClientConfig) { c.ClientID = "" },
		"team id":   func(c *ClientConfig) { c.TeamID = "" },
		"key id":    func(c *ClientConfig) { c.KeyID = "" },
		"key":       func(c *ClientConfig) { c.PrivateKey = nil },
	} {
		cfg := good
		mod(&cfg)
		if _, err := newAppleSecretMaker().secret(cfg, time.Now()); !errors.Is(err, ErrInvalidKey) && !errors.Is(err, ErrBadClient) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestParseAppleUser(t *testing.T) {
	for in, want := range map[string]string{
		`{"name":{"firstName":"Ada","lastName":"Lovelace"},"email":"a@b.c"}`: "Ada Lovelace",
		`{"name":{"firstName":"Ada"}}`:                                       "Ada",
		`{"name":{"lastName":"Lovelace"}}`:                                   "Lovelace",
		`{"name":{"firstName":"  Ada\u0000\n","lastName":"\u202eX"}}`:        "Ada X",
		`{"name":{"firstName":"` + strings.Repeat("a", 500) + `"}}`:          strings.Repeat("a", 200),
		`{"name":{"firstName":1}}`:                                           "",
		`{"name":"Ada"}`:                                                     "",
		`{"email":"x@y.z"}`:                                                  "",
		`{}`:                                                                 "",
		``:                                                                   "",
		`not json`:                                                           "",
		`[1,2]`:                                                              "",
		`{"name":{"firstName":"Ada"}} trailing`:                              "",
		strings.Repeat(" ", 20000) + `{"name":{"firstName":"Ada"}}`:                  "",
		`{"name":{"firstName":"Ada","lastName":"` + strings.Repeat("é", 300) + `"}}`: "Ada " + strings.Repeat("é", 196),
	} {
		if got := ParseAppleUser(in); got != want {
			t.Errorf("ParseAppleUser(%.40q) = %q, want %q", in, got, want)
		}
	}
}
