package idp_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

func verify(t *testing.T, f *idptest.Fake, provider string, cfg idp.ClientConfig, token, nonce string) (idp.Claims, error) {
	t.Helper()
	p, ok := f.Registry().Provider(provider)
	if !ok {
		t.Fatalf("no provider %q", provider)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return p.VerifyIDToken(ctx, cfg, token, nonce)
}

func hashed(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestVerifyIDToken(t *testing.T) {
	user := idptest.User{Subject: "sub-1", Email: " Ada@Example.COM ", EmailVerified: true, Name: "Ada L"}
	none := ""
	for _, provider := range []string{"google", "apple"} {
		f := idptest.New(t)
		cfg := f.Config(provider)
		cfg.AdditionalClientIDs = []string{"com.example.app"}
		t.Run(provider+" good token", func(t *testing.T) {
			c, err := verify(t, f, provider, cfg, f.NativeToken(provider, idptest.NativeToken{User: user, Nonce: "n-1"}), "n-1")
			if err != nil || c.Subject != "sub-1" || c.Email != "ada@example.com" || !c.EmailVerified {
				t.Fatalf("claims = %+v, %v", c, err)
			}
		})
		t.Run(provider+" additional audience", func(t *testing.T) {
			tok := f.NativeToken(provider, idptest.NativeToken{User: user, Nonce: "n-1", Audience: "com.example.app", AuthorizedParty: &none})
			if _, err := verify(t, f, provider, cfg, tok, "n-1"); err != nil {
				t.Fatal(err)
			}
			// The same token is refused where the audience is not configured.
			plain := f.Config(provider)
			if _, err := verify(t, f, provider, plain, tok, "n-1"); !errors.Is(err, idp.ErrInvalidToken) {
				t.Fatalf("without the audience: %v", err)
			}
		})
		t.Run(provider+" wrong audience", func(t *testing.T) {
			tok := f.NativeToken(provider, idptest.NativeToken{User: user, Nonce: "n-1", Audience: "someone-else", AuthorizedParty: &none})
			if _, err := verify(t, f, provider, cfg, tok, "n-1"); !errors.Is(err, idp.ErrInvalidToken) {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run(provider+" authorized party of a stranger", func(t *testing.T) {
			stranger := "stranger"
			tok := f.NativeToken(provider, idptest.NativeToken{User: user, Nonce: "n-1", AuthorizedParty: &stranger})
			if _, err := verify(t, f, provider, cfg, tok, "n-1"); !errors.Is(err, idp.ErrInvalidToken) {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run(provider+" nonce", func(t *testing.T) {
			tok := f.NativeToken(provider, idptest.NativeToken{User: user, Nonce: "n-1"})
			for _, n := range []string{"n-2", "", strings.ToUpper("n-1")} {
				if _, err := verify(t, f, provider, cfg, tok, n); !errors.Is(err, idp.ErrInvalidToken) {
					t.Errorf("nonce %q: err = %v", n, err)
				}
			}
		})
		t.Run(provider+" hashed nonce", func(t *testing.T) {
			tok := f.NativeToken(provider, idptest.NativeToken{User: user, Nonce: hashed("n-1")})
			_, err := verify(t, f, provider, cfg, tok, "n-1")
			// Only the SDK of Apple is given the hash.
			if (err == nil) != (provider == "apple") {
				t.Fatalf("err = %v", err)
			}
			// The hash of another nonce is no match.
			if _, err := verify(t, f, provider, cfg, tok, "n-2"); err == nil {
				t.Fatal("hash of another nonce accepted")
			}
		})
		t.Run(provider+" defects", func(t *testing.T) {
			for _, d := range []idptest.Defect{idptest.Expired, idptest.BadSignature, idptest.AlgNone, idptest.AlgHS256, idptest.WrongIssuer, idptest.NoSubject, idptest.UnknownKid, idptest.NoNonce, idptest.IssuedInFuture} {
				f.Clear()
				f.Set(d)
				tok := f.NativeToken(provider, idptest.NativeToken{User: user, Nonce: "n-1"})
				f.Clear()
				if _, err := verify(t, f, provider, cfg, tok, "n-1"); !errors.Is(err, idp.ErrInvalidToken) {
					t.Errorf("%s: err = %v", d, err)
				}
			}
		})
		t.Run(provider+" no token and no client", func(t *testing.T) {
			if _, err := verify(t, f, provider, cfg, "", "n-1"); !errors.Is(err, idp.ErrInvalidToken) {
				t.Errorf("no token: %v", err)
			}
			if _, err := verify(t, f, provider, idp.ClientConfig{}, "x.y.z", "n-1"); !errors.Is(err, idp.ErrBadClient) {
				t.Errorf("no client id: %v", err)
			}
		})
		t.Run(provider+" keys not available", func(t *testing.T) {
			g := idptest.New(t)
			g.Set(idptest.JWKS500)
			tok := g.NativeToken(provider, idptest.NativeToken{User: user, Nonce: "n-1"})
			if _, err := verify(t, g, provider, g.Config(provider), tok, "n-1"); !errors.Is(err, idp.ErrUnavailable) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestCleanName(t *testing.T) {
	if got := idp.CleanName("  Ada\x00 \u202eL\n" + strings.Repeat("x", 300)); strings.ContainsAny(got, "\x00\n\u202e") || len([]rune(got)) > 200 || !strings.HasPrefix(got, "Ada") {
		t.Errorf("CleanName = %q", got)
	}
}
