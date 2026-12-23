package idp

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

// Only RS256 is allowed. Any other algorithm, HS256 and none above all, is
// refused before a key is looked up: a token that names a symmetric algorithm
// must never reach a place where a public key could be used as its secret.
func TestOtherAlgorithmsAreRefusedBeforeTheKeyLookup(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString
	payload := enc([]byte(`{"iss":"x","sub":"s"}`))
	for _, alg := range []string{"HS256", "HS384", "HS512", "none", "None", "ES256", "PS256", "RS384", "RS512", "EdDSA"} {
		t.Run(alg, func(t *testing.T) {
			fetches := 0
			v := &verifier{
				keys:    newJWKSCache(func(context.Context) (keySet, error) { fetches++; return keySet{}, nil }, time.Now),
				issuers: []string{"x"},
				now:     time.Now,
			}
			header := enc([]byte(`{"alg":"` + alg + `","kid":"k1","typ":"JWT"}`))
			for _, sig := range []string{"", enc([]byte("signature"))} {
				_, err := v.verify(context.Background(), header+"."+payload+"."+sig, "aud", "nonce")
				if !errors.Is(err, ErrInvalidToken) {
					t.Errorf("signature %q: got %v, want ErrInvalidToken", sig, err)
				}
			}
			if fetches != 0 {
				t.Errorf("the keys were fetched %d times for a token of %s", fetches, alg)
			}
		})
	}
}
