package backend_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/tugrahq/tugra/examples/backend"
)

func FuzzVerify(f *testing.F) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	}))
	f.Cleanup(srv.Close)
	b := backend.New(backend.Config{Issuer: srv.URL, Audience: "backend"})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", "k1"))
	if err != nil {
		f.Fatal(err)
	}
	valid, err := jwt.Signed(signer).Claims(jwt.Claims{Issuer: srv.URL, Subject: "u", Audience: jwt.Audience{"backend"}, Expiry: jwt.NewNumericDate(time.Now().Add(time.Hour))}).Serialize()
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		"", ".", "..", "a.b.c", "a.b.c.d.e", valid, valid + "x", valid[:len(valid)/2],
		"eyJhbGciOiJub25lIn0.e30.", "\x00.\x00.\x00", "eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJSUzI1NiJ9.e30.AAAA",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		claims, err := b.Verify(context.Background(), raw)
		if err != nil {
			return
		}
		if claims == nil || claims.Subject == "" {
			t.Fatalf("an accepted token has no subject: %+v", claims)
		}
		// Only the token that was signed can be accepted. Base64 and JSON
		// leave some room in how it is written, so compare what it says.
		if claims.Subject != "u" {
			t.Fatalf("an accepted token says another subject: %q", claims.Subject)
		}
	})
}
