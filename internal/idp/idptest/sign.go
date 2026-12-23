package idptest

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func kidOf(i int) string { return fmt.Sprintf("fake-key-%d", i) }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// idToken makes the ID token for a code, with the defects that are on.
func (f *Fake) idToken(provider string, c *code) string {
	base := f.URL() + "/" + provider
	now := f.now()
	claims := map[string]any{
		"iss": base, "aud": f.clientID(provider), "sub": c.user.Subject, "nonce": c.nonce,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	if c.user.Email != "" {
		claims["email"] = c.user.Email
		claims["email_verified"] = c.user.EmailVerified
	}
	switch provider {
	case "google":
		claims["azp"] = GoogleClientID
		if c.user.Name != "" {
			claims["name"] = c.user.Name
		}
	case "apple":
		if c.user.PrivateEmail {
			claims["is_private_email"] = true
		}
	}
	f.applyClaimDefects(claims, base)

	f.mu.Lock()
	signing := f.signing
	f.mu.Unlock()
	hdr := map[string]any{"alg": "RS256", "typ": "JWT", "kid": kidOf(signing)}
	key := rsaKey(signing)
	switch {
	case f.has(UnknownKid):
		hdr["kid"] = "kid-that-was-never-published"
	case f.has(NoKid):
		delete(hdr, "kid")
	}
	return f.sign(hdr, claims, key)
}

func (f *Fake) applyClaimDefects(claims map[string]any, issuer string) {
	set := func(d Defect, fn func()) {
		if f.has(d) {
			fn()
		}
	}
	now := time.Now()
	set(WrongAudience, func() { claims["aud"] = "someone-elses-client" })
	set(AudienceListWithoutClient, func() { claims["aud"] = []string{"other-1", "other-2"} })
	set(AudienceListWithAzp, func() {
		claims["aud"] = []string{"other-1", claims["aud"].(string)}
		claims["azp"] = claims["aud"].([]string)[1]
	})
	set(AudienceListNoAzp, func() { claims["aud"] = []string{"other-1", claims["aud"].(string)}; delete(claims, "azp") })
	set(AudienceListOtherAzp, func() { claims["aud"] = []string{"other-1", claims["aud"].(string)}; claims["azp"] = "other-1" })
	set(OtherAzp, func() { claims["azp"] = "other-1" })
	set(WrongIssuer, func() { claims["iss"] = "https://evil.example" })
	set(IssuerWithoutScheme, func() { _, rest, _ := strings.Cut(issuer, "://"); claims["iss"] = rest })
	set(Expired, func() { claims["exp"] = now.Add(-10 * time.Minute).Unix(); claims["iat"] = now.Add(-time.Hour).Unix() })
	set(NotYetValid, func() { claims["nbf"] = now.Add(10 * time.Minute).Unix() })
	set(IssuedInFuture, func() { claims["iat"] = now.Add(10 * time.Minute).Unix() })
	set(NoExpiry, func() { delete(claims, "exp") })
	set(NonceMismatch, func() { claims["nonce"] = "another-nonce" })
	set(NoNonce, func() { delete(claims, "nonce") })
	set(NoSubject, func() { delete(claims, "sub") })
	set(LongSubject, func() { claims["sub"] = strings.Repeat("s", 300) })
	set(HugeToken, func() { claims["padding"] = strings.Repeat("p", 100<<10) })
	set(NoEmail, func() { delete(claims, "email"); delete(claims, "email_verified") })
	verified, _ := claims["email_verified"].(bool)
	set(EmailVerifiedStringTrue, func() { claims["email_verified"] = fmt.Sprint(verified) })
	set(EmailVerifiedStringFalse, func() { claims["email_verified"] = "false" })
	set(EmailVerifiedMissing, func() { delete(claims, "email_verified") })
	set(EmailVerifiedNumber, func() { claims["email_verified"] = 1 })
	set(EmailVerifiedStringUpper, func() { claims["email_verified"] = "TRUE" })
	set(PrivateEmailString, func() { claims["is_private_email"] = "true" })
	set(PrivateEmailStringFalse, func() { claims["is_private_email"] = "false" })
}

func (f *Fake) sign(hdr, claims map[string]any, key *rsa.PrivateKey) string {
	switch {
	case f.has(AlgNone):
		hdr["alg"] = "none"
		return b64(mustJSON(hdr)) + "." + b64(mustJSON(claims)) + "."
	case f.has(AlgHS256):
		// The classic confusion: HMAC with the public key as the secret.
		hdr["alg"] = "HS256"
		in := b64(mustJSON(hdr)) + "." + b64(mustJSON(claims))
		der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		mac := hmac.New(sha256.New, der)
		mac.Write([]byte(in))
		return in + "." + b64(mac.Sum(nil))
	}
	h := crypto.SHA256
	if f.has(AlgRS384) {
		h, hdr["alg"] = crypto.SHA384, "RS384"
	}
	in := b64(mustJSON(hdr)) + "." + b64(mustJSON(claims))
	digest := h.New()
	digest.Write([]byte(in))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, h, digest.Sum(nil))
	if err != nil {
		panic(err)
	}
	if f.has(BadSignature) {
		signature[len(signature)-1] ^= 0xff
		signature[0] ^= 0xff
	}
	return in + "." + b64(signature)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// keys is the JWKS endpoint.
func (f *Fake) keys(w http.ResponseWriter, r *http.Request) {
	f.count("jwks")
	switch {
	case f.has(SlowJWKS):
		sleep(r, 10*time.Second)
	case f.has(JWKS500):
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		return
	case f.has(JWKSRedirect):
		http.Redirect(w, r, "/moved", http.StatusFound)
		return
	}
	f.mu.Lock()
	published := append([]int(nil), f.published...)
	maxAge := f.maxAge
	f.mu.Unlock()
	var keys []any
	if f.has(JWKSWeakKeys) {
		keys = append(keys, jose.JSONWebKey{Key: &weakRSAKey().PublicKey, KeyID: "weak", Use: "sig", Algorithm: "RS256"},
			jose.JSONWebKey{Key: &f.appleKey.PublicKey, KeyID: "ec", Use: "sig"})
	} else {
		for _, i := range published {
			keys = append(keys, jose.JSONWebKey{Key: &rsaKey(i).PublicKey, KeyID: kidOf(i), Use: "sig", Algorithm: "RS256"})
		}
	}
	doc := map[string]any{"keys": keys}
	if f.has(JWKSHuge) {
		doc["padding"] = strings.Repeat("j", 300<<10)
	}
	w.Header().Set("Cache-Control", fmt.Sprintf("public, max-age=%d", maxAge))
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	b, err := json.Marshal(doc)
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	_, _ = io.Writer(w).Write(b)
}
