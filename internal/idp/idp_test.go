package idp_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

const redirect = "https://tugra.example/t/acme/login/social/callback"

func randomString() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// flow is one sign-in against the fake: the authorization URL, the callback
// of the fake, and the token request.
type flow struct {
	f                *idptest.Fake
	p                idp.Provider
	cfg              idp.ClientConfig
	nonce, verifier  string
	exchangeNonce    string
	exchangeVerifier string
}

func newFlow(t *testing.T, f *idptest.Fake, name string) *flow {
	t.Helper()
	f.RegisterRedirect(redirect)
	p, ok := f.Registry().Provider(name)
	if !ok {
		t.Fatalf("no provider %q", name)
	}
	fl := &flow{f: f, p: p, cfg: f.Config(name), nonce: randomString(), verifier: randomString() + randomString()}
	fl.exchangeNonce, fl.exchangeVerifier = fl.nonce, fl.verifier
	return fl
}

func (fl *flow) run(t *testing.T) (idp.Claims, error) {
	t.Helper()
	sum := sha256.Sum256([]byte(fl.verifier))
	u := fl.p.AuthURL(idp.AuthParams{
		ClientID: fl.cfg.ClientID, RedirectURI: redirect, State: "state-1", Nonce: fl.nonce,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), MicrosoftTenant: fl.cfg.MicrosoftTenant,
	})
	cb, err := fl.f.Authorize(u)
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	if cb.Values.Get("state") != "state-1" {
		t.Fatalf("state = %q", cb.Values.Get("state"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return fl.p.Exchange(ctx, fl.cfg, cb.Values.Get("code"), redirect, fl.exchangeVerifier, fl.exchangeNonce)
}

func TestHappyPath(t *testing.T) {
	for _, name := range []string{"google", "apple"} {
		t.Run(name, func(t *testing.T) {
			f := idptest.New(t)
			f.SetUser(name, idptest.User{Subject: "sub-1", Email: "  Ada@Example.COM ", EmailVerified: true, Name: "Ada L"})
			c, err := newFlow(t, f, name).run(t)
			if err != nil {
				t.Fatal(err)
			}
			if c.Subject != "sub-1" || c.Email != "ada@example.com" || !c.EmailVerified {
				t.Errorf("claims = %+v", c)
			}
			if name == "google" && c.Name != "Ada L" {
				t.Errorf("name = %q", c.Name)
			}
			if name == "apple" && c.Name != "" {
				t.Errorf("apple name from the signed token must stay empty, got %q", c.Name)
			}
		})
	}
}

func TestApplePrivateEmail(t *testing.T) {
	f := idptest.New(t)
	f.SetUser("apple", idptest.User{Subject: "s", Email: "x@privaterelay.appleid.com", EmailVerified: true, PrivateEmail: true})
	c, err := newFlow(t, f, "apple").run(t)
	if err != nil || !c.PrivateEmail {
		t.Fatalf("claims = %+v, err = %v", c, err)
	}
}

// Each defect of the fake makes one rule fail, and the error says what kind.
func TestDefects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		defect idptest.Defect
		want   error
	}{
		{"wrong audience", idptest.WrongAudience, idp.ErrInvalidToken},
		{"audience list without the client", idptest.AudienceListWithoutClient, idp.ErrInvalidToken},
		{"wrong issuer", idptest.WrongIssuer, idp.ErrInvalidToken},
		{"expired", idptest.Expired, idp.ErrInvalidToken},
		{"not yet valid", idptest.NotYetValid, idp.ErrInvalidToken},
		{"issued in the future", idptest.IssuedInFuture, idp.ErrInvalidToken},
		{"no expiry", idptest.NoExpiry, idp.ErrInvalidToken},
		{"bad signature", idptest.BadSignature, idp.ErrInvalidToken},
		{"alg none", idptest.AlgNone, idp.ErrInvalidToken},
		{"alg HS256 with the public key", idptest.AlgHS256, idp.ErrInvalidToken},
		{"alg RS384", idptest.AlgRS384, idp.ErrInvalidToken},
		{"nonce mismatch", idptest.NonceMismatch, idp.ErrInvalidToken},
		{"no nonce", idptest.NoNonce, idp.ErrInvalidToken},
		{"unknown kid", idptest.UnknownKid, idp.ErrInvalidToken},
		{"no kid", idptest.NoKid, idp.ErrInvalidToken},
		{"no subject", idptest.NoSubject, idp.ErrInvalidToken},
		{"long subject", idptest.LongSubject, idp.ErrInvalidToken},
		{"huge token", idptest.HugeToken, idp.ErrInvalidToken},
		{"no id token", idptest.NoIDToken, idp.ErrInvalidToken},
		{"token endpoint 500", idptest.Token500, idp.ErrUnavailable},
		{"token endpoint redirect", idptest.TokenRedirect, idp.ErrUnavailable},
		{"token body too large", idptest.TokenBodyHuge, idp.ErrUnavailable},
		{"token not JSON", idptest.TokenNotJSON, idp.ErrUnavailable},
		{"token endpoint invalid_grant", idptest.TokenInvalidGrant, idp.ErrBadGrant},
		{"token endpoint invalid_client", idptest.TokenInvalidClient, idp.ErrBadClient},
		{"jwks 500, nothing cached", idptest.JWKS500, idp.ErrUnavailable},
		{"jwks redirect", idptest.JWKSRedirect, idp.ErrUnavailable},
		{"jwks too large", idptest.JWKSHuge, idp.ErrUnavailable},
		{"jwks only weak keys", idptest.JWKSWeakKeys, idp.ErrUnavailable},
	} {
		for _, name := range []string{"google", "apple", "microsoft"} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				f := idptest.New(t)
				f.Set(tc.defect)
				_, err := newFlow(t, f, name).run(t)
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
			})
		}
	}
}

func TestEmailVerifiedForms(t *testing.T) {
	for _, tc := range []struct {
		name   string
		defect idptest.Defect
		user   idptest.User
		want   bool
	}{
		{"bool true", "", idptest.User{EmailVerified: true}, true},
		{"bool false", "", idptest.User{EmailVerified: false}, false},
		{"string true", idptest.EmailVerifiedStringTrue, idptest.User{EmailVerified: true}, true},
		{"string false", idptest.EmailVerifiedStringFalse, idptest.User{EmailVerified: true}, false},
		{"missing", idptest.EmailVerifiedMissing, idptest.User{EmailVerified: true}, false},
		{"number one", idptest.EmailVerifiedNumber, idptest.User{EmailVerified: true}, false},
		{"string TRUE is not true", idptest.EmailVerifiedStringUpper, idptest.User{EmailVerified: true}, false},
	} {
		for _, name := range []string{"google", "apple"} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				f := idptest.New(t)
				u := tc.user
				u.Subject, u.Email = "s", "a@example.com"
				f.SetUser(name, u)
				if tc.defect != "" {
					f.Set(tc.defect)
				}
				c, err := newFlow(t, f, name).run(t)
				if err != nil || c.EmailVerified != tc.want {
					t.Fatalf("verified = %v, err = %v, want %v", c.EmailVerified, err, tc.want)
				}
			})
		}
	}
}

func TestPrivateEmailForms(t *testing.T) {
	for _, tc := range []struct {
		defect idptest.Defect
		want   bool
	}{
		{"", true}, {idptest.PrivateEmailString, true}, {idptest.PrivateEmailStringFalse, false},
	} {
		f := idptest.New(t)
		f.SetUser("apple", idptest.User{Subject: "s", Email: "a@example.com", EmailVerified: true, PrivateEmail: true})
		if tc.defect != "" {
			f.Set(tc.defect)
		}
		c, err := newFlow(t, f, "apple").run(t)
		if err != nil || c.PrivateEmail != tc.want {
			t.Errorf("%q: private = %v, err = %v", tc.defect, c.PrivateEmail, err)
		}
	}
}

// A token without an email is not an error of the layer: the caller decides
// (ErrSocialEmailMissing). The claims say so.
func TestMissingEmail(t *testing.T) {
	for _, name := range []string{"google", "apple"} {
		f := idptest.New(t)
		f.Set(idptest.NoEmail)
		c, err := newFlow(t, f, name).run(t)
		if err != nil || c.Email != "" || c.EmailVerified {
			t.Errorf("%s: claims = %+v, err = %v", name, c, err)
		}
	}
}

func TestExchangeRejectsWrongNonceAndVerifier(t *testing.T) {
	t.Run("nonce", func(t *testing.T) {
		fl := newFlow(t, idptest.New(t), "google")
		fl.exchangeNonce = "another"
		if _, err := fl.run(t); !errors.Is(err, idp.ErrInvalidToken) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("empty nonce is never accepted", func(t *testing.T) {
		f := idptest.New(t)
		f.Set(idptest.NoNonce)
		fl := newFlow(t, f, "google")
		fl.exchangeNonce = ""
		if _, err := fl.run(t); !errors.Is(err, idp.ErrInvalidToken) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("PKCE verifier", func(t *testing.T) {
		fl := newFlow(t, idptest.New(t), "google")
		fl.exchangeVerifier = "not-the-verifier-0123456789012345678901234567890"
		if _, err := fl.run(t); !errors.Is(err, idp.ErrBadGrant) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestCodeIsSingleUse(t *testing.T) {
	f := idptest.New(t)
	fl := newFlow(t, f, "google")
	if _, err := fl.run(t); err != nil {
		t.Fatal(err)
	}
	// The same code again: run() asks for a new code, so replay by hand.
	cb, _ := f.Authorize(fl.p.AuthURL(idp.AuthParams{ClientID: fl.cfg.ClientID, RedirectURI: redirect, State: "s", Nonce: fl.nonce}))
	code := cb.Values.Get("code")
	for i, want := range []error{nil, idp.ErrBadGrant} {
		_, err := fl.p.Exchange(context.Background(), fl.cfg, code, redirect, "", fl.nonce)
		if (want == nil && err != nil) || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("use %d: err = %v", i, err)
		}
	}
}

func TestWrongClientSecret(t *testing.T) {
	for _, name := range []string{"google", "apple"} {
		f := idptest.New(t)
		fl := newFlow(t, f, name)
		switch name {
		case "google":
			fl.cfg.ClientSecret = []byte("wrong")
		case "apple":
			fl.cfg.KeyID = "OTHERKEY12"
		}
		if _, err := fl.run(t); !errors.Is(err, idp.ErrBadClient) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestSlowTokenEndpointIsCutByTheContext(t *testing.T) {
	f := idptest.New(t)
	f.Set(idptest.SlowToken)
	fl := newFlow(t, f, "google")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	cb, err := f.Authorize(fl.p.AuthURL(idp.AuthParams{ClientID: fl.cfg.ClientID, RedirectURI: redirect, State: "s", Nonce: fl.nonce}))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = fl.p.Exchange(ctx, fl.cfg, cb.Values.Get("code"), redirect, "", fl.nonce)
	if !errors.Is(err, idp.ErrUnavailable) || time.Since(start) > 5*time.Second {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}
}

func TestIssuerFormsOfGoogle(t *testing.T) {
	f := idptest.New(t)
	f.Set(idptest.IssuerWithoutScheme)
	if _, err := newFlow(t, f, "google").run(t); err != nil {
		t.Fatalf("google issuer without scheme: %v", err)
	}
	f = idptest.New(t)
	f.Set(idptest.IssuerWithoutScheme)
	if _, err := newFlow(t, f, "apple").run(t); !errors.Is(err, idp.ErrInvalidToken) {
		t.Fatalf("apple must not accept it: %v", err)
	}
}

func TestAudienceListAndAzp(t *testing.T) {
	for _, tc := range []struct {
		defect idptest.Defect
		ok     bool
	}{
		{idptest.AudienceListWithAzp, true},
		{idptest.AudienceListNoAzp, false},
		{idptest.AudienceListOtherAzp, false},
		{idptest.OtherAzp, false},
	} {
		f := idptest.New(t)
		f.Set(tc.defect)
		_, err := newFlow(t, f, "google").run(t)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.defect, err)
		}
	}
}

func TestRegistry(t *testing.T) {
	r := idp.Default(nil)
	for _, n := range []string{"google", "apple"} {
		p, ok := r.Provider(n)
		if !ok || p.Name() != n {
			t.Errorf("provider %q: %v %v", n, p, ok)
		}
	}
	if _, ok := r.Provider("gitlab"); ok {
		t.Error("unknown provider found")
	}
	g, _ := r.Provider("google")
	a, _ := r.Provider("apple")
	if g.ResponseMode() != "query" || a.ResponseMode() != "form_post" {
		t.Errorf("response modes: %q %q", g.ResponseMode(), a.ResponseMode())
	}
}
