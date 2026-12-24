package idp

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func rules() tokenRules {
	return tokenRules{issuers: []string{"https://iss.example"}, audience: "client-1", nonce: "nonce-1"}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func claimsJSON(mod map[string]any) []byte {
	m := map[string]any{
		"iss": "https://iss.example", "sub": "sub-1", "aud": "client-1", "nonce": "nonce-1",
		"exp": t0.Add(time.Hour).Unix(), "iat": t0.Unix(), "email": "A@Example.com", "email_verified": true,
	}
	for k, v := range mod {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return mustJSON(m)
}

func TestCheckClaims(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  map[string]any
		ok   bool
	}{
		{"valid", nil, true},
		{"audience array with the client", map[string]any{"aud": []string{"client-1"}}, true},
		{"audience array of two with azp", map[string]any{"aud": []string{"other", "client-1"}, "azp": "client-1"}, true},
		{"audience array of two without azp", map[string]any{"aud": []string{"other", "client-1"}}, false},
		{"audience array of two with another azp", map[string]any{"aud": []string{"other", "client-1"}, "azp": "other"}, false},
		{"azp that is not the client", map[string]any{"azp": "other"}, false},
		{"audience array without the client", map[string]any{"aud": []string{"other"}}, false},
		{"empty audience array", map[string]any{"aud": []string{}}, false},
		{"audience of another client", map[string]any{"aud": "client-2"}, false},
		{"audience prefix", map[string]any{"aud": "client-1x"}, false},
		{"no audience", map[string]any{"aud": nil}, false},
		{"audience a number", map[string]any{"aud": 1}, false},
		{"another issuer", map[string]any{"iss": "https://evil.example"}, false},
		{"issuer with a slash", map[string]any{"iss": "https://iss.example/"}, false},
		{"no issuer", map[string]any{"iss": nil}, false},
		{"issuer a number", map[string]any{"iss": 5}, false},
		{"nonce differs", map[string]any{"nonce": "nonce-2"}, false},
		{"nonce prefix", map[string]any{"nonce": "nonce-"}, false},
		{"no nonce", map[string]any{"nonce": nil}, false},
		{"nonce empty", map[string]any{"nonce": ""}, false},
		{"nonce a number", map[string]any{"nonce": 1}, false},
		{"no subject", map[string]any{"sub": nil}, false},
		{"empty subject", map[string]any{"sub": ""}, false},
		{"subject 255 bytes", map[string]any{"sub": strings.Repeat("a", 255)}, true},
		{"subject 256 bytes", map[string]any{"sub": strings.Repeat("a", 256)}, false},
		{"subject with a control character", map[string]any{"sub": "a\x01b"}, false},
		{"subject with a newline", map[string]any{"sub": "a\nb"}, false},
		{"subject with a zero width character", map[string]any{"sub": "a\u200bb"}, false},
		{"subject a number", map[string]any{"sub": 12345}, false},
		{"expired 61 s ago", map[string]any{"exp": t0.Add(-61 * time.Second).Unix()}, false},
		{"expired 59 s ago (skew)", map[string]any{"exp": t0.Add(-59 * time.Second).Unix()}, true},
		{"no expiry", map[string]any{"exp": nil}, false},
		{"expiry a string", map[string]any{"exp": "9999999999"}, false},
		{"expiry negative", map[string]any{"exp": -1}, false},
		{"expiry fractional", map[string]any{"exp": float64(t0.Add(time.Hour).Unix()) + 0.5}, true},
		{"issued 59 s in the future (skew)", map[string]any{"iat": t0.Add(59 * time.Second).Unix()}, true},
		{"issued 61 s in the future", map[string]any{"iat": t0.Add(61 * time.Second).Unix()}, false},
		{"no iat", map[string]any{"iat": nil}, false},
		{"nbf 59 s in the future (skew)", map[string]any{"nbf": t0.Add(59 * time.Second).Unix()}, true},
		{"nbf 61 s in the future", map[string]any{"nbf": t0.Add(61 * time.Second).Unix()}, false},
		{"nbf in the past", map[string]any{"nbf": t0.Add(-time.Hour).Unix()}, true},
		{"nbf a string", map[string]any{"nbf": "x"}, false},
		{"email of another type", map[string]any{"email": 7}, false},
		{"name of another type", map[string]any{"name": []int{1}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := decodeClaims(claimsJSON(tc.mod))
			if err == nil {
				err = rules().check(c, t0)
			}
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok = %v", err, tc.ok)
			}
			if err != nil && !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err = %v is not ErrInvalidToken", err)
			}
		})
	}
}

func TestEmptyExpectedNonceNeverMatches(t *testing.T) {
	r := rules()
	r.nonce = ""
	c, _ := decodeClaims(claimsJSON(map[string]any{"nonce": ""}))
	if err := r.check(c, t0); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestAnyIssuerOfTheList(t *testing.T) {
	r := rules()
	r.issuers = []string{"https://iss.example", "iss.example"}
	for _, iss := range []string{"https://iss.example", "iss.example"} {
		c, _ := decodeClaims(claimsJSON(map[string]any{"iss": iss}))
		if err := r.check(c, t0); err != nil {
			t.Errorf("%s: %v", iss, err)
		}
	}
	c, _ := decodeClaims(claimsJSON(map[string]any{"iss": "other"}))
	if err := r.check(c, t0); err == nil {
		t.Error("other issuer accepted")
	}
}

func TestDecodeClaimsBooleans(t *testing.T) {
	for _, tc := range []struct {
		value any
		want  bool
	}{
		{true, true}, {false, false}, {"true", true}, {"false", false}, {"TRUE", false}, {"True", false},
		{"1", false}, {1, false}, {0, false}, {nil, false}, {[]bool{true}, false}, {map[string]bool{"a": true}, false}, {"", false},
	} {
		for _, field := range []string{"email_verified", "is_private_email"} {
			c, err := decodeClaims(claimsJSON(map[string]any{field: tc.value}))
			if err != nil {
				t.Fatalf("%s=%v: %v", field, tc.value, err)
			}
			got := c.emailVerified
			if field == "is_private_email" {
				got = c.privateEmail
			}
			if got != tc.want {
				t.Errorf("%s=%#v: %v, want %v", field, tc.value, got, tc.want)
			}
		}
	}
}

func TestDecodeClaimsRejectsBadDocuments(t *testing.T) {
	for _, in := range []string{``, `null`, `[]`, `"x"`, `1`, `{`, `{"iss":"a"} {"iss":"b"}`, `{"iss":"a"}x`} {
		if _, err := decodeClaims([]byte(in)); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestDuplicateKeysDoNotHideAnAudience(t *testing.T) {
	// encoding/json takes the last value; the signed payload is what counts, and
	// a token with a repeated key is refused outright.
	in := `{"iss":"https://iss.example","sub":"s","aud":"client-1","aud":"other","nonce":"nonce-1","exp":9999999999,"iat":1}`
	if _, err := decodeClaims([]byte(in)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestToClaimsNormalizesEmail(t *testing.T) {
	c, _ := decodeClaims(claimsJSON(map[string]any{"email": "  A@Example.COM ", "name": " Ada "}))
	got := c.claims()
	if got.Email != "a@example.com" || got.Name != "Ada" || got.Subject != "sub-1" || !got.EmailVerified {
		t.Errorf("claims = %+v", got)
	}
}

func FuzzDecodeClaims(f *testing.F) {
	f.Add(claimsJSON(nil))
	f.Add(claimsJSON(map[string]any{"aud": []string{"a", "client-1"}, "azp": "client-1", "email_verified": "true"}))
	f.Add([]byte(`{"exp":1e999,"iat":-1,"nbf":"x","aud":[1,[2]],"email":[],"sub":{}}`))
	f.Add([]byte(`{"aud":"a","aud":"b"}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := decodeClaims(in)
		if err != nil {
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err = %v", err)
			}
			return
		}
		cerr := rules().check(c, t0)
		if cerr == nil {
			// Whatever passes the checks has the shape that the caller relies on.
			if c.sub == "" || len(c.sub) > 255 || c.nonce != "nonce-1" || c.iss != "https://iss.example" {
				t.Fatalf("accepted %+v", c)
			}
			got := c.claims()
			if got.Subject != c.sub || got.Email != strings.ToLower(got.Email) || strings.ContainsAny(got.Name, "\x00\n\r") {
				t.Fatalf("claims %+v", got)
			}
			if got.EmailVerified != c.emailVerified {
				t.Fatalf("email_verified %v", got.EmailVerified)
			}
		} else if !errors.Is(cerr, ErrInvalidToken) {
			t.Fatalf("err = %v", cerr)
		}
	})
}

func FuzzParseAppleUser(f *testing.F) {
	f.Add(`{"name":{"firstName":"Ada","lastName":"L"},"email":"a@b.c"}`)
	f.Add(`{"name":null}`)
	f.Add(strings.Repeat("{", 100))
	f.Fuzz(func(t *testing.T, in string) {
		got := ParseAppleUser(in)
		if len([]rune(got)) > 200 || strings.ContainsFunc(got, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			t.Fatalf("%q", got)
		}
		if got != strings.TrimSpace(got) {
			t.Fatalf("not trimmed: %q", got)
		}
		_ = fmt.Sprint(got)
	})
}

func TestAdditionalAudiencesAndAuthorizedParty(t *testing.T) {
	r := rules()
	r.extraAudiences = []string{"android-1", "ios-1"}
	for _, tc := range []struct {
		name string
		mod  map[string]any
		ok   bool
	}{
		{"extra audience alone", map[string]any{"aud": "ios-1"}, true},
		{"web client as aud, app as azp", map[string]any{"aud": "client-1", "azp": "android-1"}, true},
		{"extra audience, azp the web client", map[string]any{"aud": "ios-1", "azp": "client-1"}, true},
		{"azp of nobody we know", map[string]any{"aud": "client-1", "azp": "evil-1"}, false},
		{"azp of nobody we know, extra aud", map[string]any{"aud": "ios-1", "azp": "evil-1"}, false},
		{"two audiences, no azp", map[string]any{"aud": []string{"client-1", "ios-1"}, "azp": nil}, false},
		{"two audiences, azp ours", map[string]any{"aud": []string{"other-1", "ios-1"}, "azp": "ios-1"}, true},
		{"two audiences, azp not ours", map[string]any{"aud": []string{"ios-1", "other-1"}, "azp": "other-1"}, false},
		{"audience that is not listed", map[string]any{"aud": "ios-2"}, false},
		{"empty audience", map[string]any{"aud": ""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := decodeClaims(claimsJSON(tc.mod))
			if err == nil {
				err = r.check(c, t0)
			}
			if tc.ok != (err == nil) {
				t.Fatalf("err = %v, want ok = %v", err, tc.ok)
			}
		})
	}
	// Without the list the extra audience is refused.
	c, _ := decodeClaims(claimsJSON(map[string]any{"aud": "ios-1"}))
	if err := rules().check(c, t0); err == nil {
		t.Error("an audience that is not configured was accepted")
	}
}

func TestAlternativeNonce(t *testing.T) {
	r := rules()
	r.altNonce = "hashed-1"
	for nonce, ok := range map[string]bool{"nonce-1": true, "hashed-1": true, "hashed-2": false, "": false} {
		c, _ := decodeClaims(claimsJSON(map[string]any{"nonce": nonce}))
		if err := r.check(c, t0); (err == nil) != ok {
			t.Errorf("nonce %q: err = %v, want ok = %v", nonce, err, ok)
		}
	}
	// No alternative: the hash is not a second value.
	c, _ := decodeClaims(claimsJSON(map[string]any{"nonce": "hashed-1"}))
	if err := rules().check(c, t0); err == nil {
		t.Error("an alternative nonce was accepted without being set")
	}
}
