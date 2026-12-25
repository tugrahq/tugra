package idp_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

func verifyEvent(t *testing.T, f *idptest.Fake, cfg idp.ClientConfig, token string) (idp.Event, error) {
	t.Helper()
	p, _ := f.Registry().Provider("apple")
	v, ok := p.(idp.EventVerifier)
	if !ok {
		t.Fatal("Apple does not verify events")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return v.VerifyEvent(ctx, cfg, token)
}

func TestGoogleDoesNotVerifyEvents(t *testing.T) {
	p, _ := idptest.New(t).Registry().Provider("google")
	if _, ok := p.(idp.EventVerifier); ok {
		t.Fatal("Google verifies events")
	}
}

func TestVerifyEvent(t *testing.T) {
	f := idptest.New(t)
	cfg := f.Config("apple")
	cfg.AdditionalClientIDs = []string{"com.example.app"}
	good := idptest.EventToken{Type: idp.EventConsentRevoked, Subject: "001.abc"}

	t.Run("good event", func(t *testing.T) {
		e, err := verifyEvent(t, f, cfg, f.EventToken("apple", good))
		if err != nil || e.Type != idp.EventConsentRevoked || e.Subject != "001.abc" || e.ID == "" || e.Time.IsZero() {
			t.Fatalf("event = %+v, %v", e, err)
		}
	})
	t.Run("additional audience", func(t *testing.T) {
		tok := f.EventToken("apple", idptest.EventToken{Type: idp.EventAccountDelete, Subject: "s", Audience: "com.example.app"})
		if _, err := verifyEvent(t, f, cfg, tok); err != nil {
			t.Fatal(err)
		}
		if _, err := verifyEvent(t, f, f.Config("apple"), tok); !errors.Is(err, idp.ErrInvalidToken) {
			t.Fatalf("without the audience: %v", err)
		}
	})
	t.Run("wrong audience", func(t *testing.T) {
		tok := f.EventToken("apple", idptest.EventToken{Type: idp.EventAccountDelete, Subject: "s", Audience: "someone-else"})
		if _, err := verifyEvent(t, f, cfg, tok); !errors.Is(err, idp.ErrInvalidToken) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("age", func(t *testing.T) {
		for name, at := range map[string]time.Time{
			"older than a day": time.Now().Add(-idp.MaxEventAge - time.Minute),
			"in the future":    time.Now().Add(10 * time.Minute),
		} {
			g := good
			g.IssuedAt = at
			if _, err := verifyEvent(t, f, cfg, f.EventToken("apple", g)); !errors.Is(err, idp.ErrInvalidToken) {
				t.Errorf("%s: err = %v", name, err)
			}
		}
		g := good
		g.IssuedAt = time.Now().Add(-idp.MaxEventAge + time.Hour)
		if _, err := verifyEvent(t, f, cfg, f.EventToken("apple", g)); err != nil {
			t.Errorf("a late delivery: %v", err)
		}
	})
	t.Run("no subject, no event id", func(t *testing.T) {
		if _, err := verifyEvent(t, f, cfg, f.EventToken("apple", idptest.EventToken{Type: idp.EventConsentRevoked})); !errors.Is(err, idp.ErrInvalidToken) {
			t.Errorf("no subject: %v", err)
		}
		tok := f.EventToken("apple", idptest.EventToken{Type: idp.EventConsentRevoked, Subject: "s", Raw: "{}"})
		if _, err := verifyEvent(t, f, cfg, tok); !errors.Is(err, idp.ErrInvalidToken) {
			t.Errorf("empty event: %v", err)
		}
	})
	t.Run("defects", func(t *testing.T) {
		for _, d := range []idptest.Defect{idptest.BadSignature, idptest.AlgNone, idptest.AlgHS256, idptest.WrongIssuer, idptest.UnknownKid, idptest.WrongAudience} {
			f.Clear()
			f.Set(d)
			tok := f.EventToken("apple", good)
			f.Clear()
			if _, err := verifyEvent(t, f, cfg, tok); !errors.Is(err, idp.ErrInvalidToken) {
				t.Errorf("%s: err = %v", d, err)
			}
		}
	})
	t.Run("no token and no client", func(t *testing.T) {
		if _, err := verifyEvent(t, f, cfg, ""); !errors.Is(err, idp.ErrInvalidToken) {
			t.Errorf("no token: %v", err)
		}
		if _, err := verifyEvent(t, f, idp.ClientConfig{}, "x.y.z"); !errors.Is(err, idp.ErrBadClient) {
			t.Errorf("no client id: %v", err)
		}
	})
	t.Run("keys not available", func(t *testing.T) {
		g := idptest.New(t)
		g.Set(idptest.JWKS500)
		if _, err := verifyEvent(t, g, g.Config("apple"), g.EventToken("apple", good)); !errors.Is(err, idp.ErrUnavailable) {
			t.Errorf("err = %v", err)
		}
	})
}
