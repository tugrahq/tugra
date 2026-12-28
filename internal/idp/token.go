package idp

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-jose/go-jose/v4"

	"github.com/tugrahq/tugra/internal/identity"
)

// Limits of ID token validation.
const (
	clockSkew     = 60 * time.Second
	maxIDToken    = 16 << 10 // bytes; real tokens are about 1.5 KB
	maxSubject    = 255
	maxNameRunes  = 200
	maxNumericDay = 253402300799 // 9999-12-31, the end of what a date can be
)

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidToken, fmt.Sprintf(format, a...))
}

// rawClaims are the claims of a token as read, before the rules are applied.
// A zero time means the claim is absent.
type rawClaims struct {
	iss, sub, azp, nonce, email, name, hd, tid string
	aud                                        []string
	exp, iat, nbf, authTime                    time.Time
	emailVerified, privateEmail                bool
	// verifiedSet says that the token has an email_verified claim, true or not.
	// xmsEdov is the claim of Microsoft Entra ID: the domain of the address is
	// owned by the tenant of the account.
	verifiedSet, xmsEdov bool
}

// readObject reads the payload of a token as one JSON object without repeated
// keys and without data after it, and returns the raw value of every key.
func readObject(payload []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, invalid("claims are not an object")
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		kt, err := dec.Token()
		key, ok := kt.(string)
		if err != nil || !ok {
			return nil, invalid("claims are not valid")
		}
		if _, dup := fields[key]; dup {
			return nil, invalid("a claim is repeated")
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, invalid("claims are not valid")
		}
		fields[key] = v
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return nil, invalid("claims are not valid")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid("data after the claims")
	}
	return fields, nil
}

// decodeClaims reads the payload of a token. It is strict: the payload must be
// one JSON object without repeated keys, and every claim that Tugra reads must
// have its type (strings are strings, times are numbers). email_verified and
// is_private_email are the exception: they are true for the boolean true and
// for the string "true", and false for everything else.
func decodeClaims(payload []byte) (rawClaims, error) {
	fields, err := readObject(payload)
	if err != nil {
		return rawClaims{}, err
	}

	var c rawClaims
	for name, dst := range map[string]*string{"iss": &c.iss, "sub": &c.sub, "azp": &c.azp, "nonce": &c.nonce, "email": &c.email, "name": &c.name, "hd": &c.hd, "tid": &c.tid} {
		if raw, ok := fields[name]; ok && !isNull(raw) {
			if err := json.Unmarshal(raw, dst); err != nil {
				return rawClaims{}, invalid("claim %s is not a string", name)
			}
		}
	}
	if raw, ok := fields["aud"]; ok && !isNull(raw) {
		if err := json.Unmarshal(raw, &c.aud); err != nil {
			var one string
			if err := json.Unmarshal(raw, &one); err != nil {
				return rawClaims{}, invalid("claim aud is not a string or a list of strings")
			}
			c.aud = []string{one}
		}
	}
	for name, dst := range map[string]*time.Time{"exp": &c.exp, "iat": &c.iat, "nbf": &c.nbf} {
		if raw, ok := fields[name]; ok && !isNull(raw) {
			t, err := numericDate(raw)
			if err != nil {
				return rawClaims{}, invalid("claim %s is not a date", name)
			}
			*dst = t
		}
	}
	// An auth_time that cannot be read is like none: it is not a reason to
	// refuse a sign-in that did not ask for a fresh one.
	if raw, ok := fields["auth_time"]; ok && !isNull(raw) {
		if t, err := numericDate(raw); err == nil {
			c.authTime = t
		}
	}
	c.emailVerified = truthy(fields["email_verified"])
	c.privateEmail = truthy(fields["is_private_email"])
	if raw, ok := fields["email_verified"]; ok && !isNull(raw) {
		c.verifiedSet = true
	}
	c.xmsEdov = truthyOrOne(fields["xms_edov"])
	return c, nil
}

func isNull(raw json.RawMessage) bool { return string(bytes.TrimSpace(raw)) == "null" }

// truthy is true for the JSON boolean true and the JSON string "true".
func truthy(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	return json.Unmarshal(raw, &s) == nil && s == "true"
}

// truthyOrOne is truthy that also takes the number 1 and the string "1", which
// is how Microsoft sends a flag in the tokens of some versions.
func truthyOrOne(raw json.RawMessage) bool {
	if truthy(raw) {
		return true
	}
	t := string(bytes.TrimSpace(raw))
	return t == "1" || t == `"1"`
}

func numericDate(raw json.RawMessage) (time.Time, error) {
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || f < 0 || f > maxNumericDay {
		return time.Time{}, errors.New("not a date")
	}
	sec, frac := math.Modf(f)
	t := time.Unix(int64(sec), int64(frac*1e9)).UTC()
	if t.IsZero() { // zero is "absent"; the 1970 epoch is not a valid expiry anyway
		t = t.Add(time.Nanosecond)
	}
	return t, nil
}

// tokenRules are what a token must say.
type tokenRules struct {
	issuers  []string
	audience string
	nonce    string
	// extraAudiences are more audiences that are as good as audience (the
	// additional client ids of the native sign-in). altNonce is a second value
	// that the nonce claim may have (the SHA-256 of nonce, see Apple).
	extraAudiences []string
	altNonce       string
	// microsoftTenant is the tenant setting of Microsoft, see
	// microsoftTenantMatches. It is read only by a verifier with msIssuer.
	microsoftTenant string
}

// audienceOK says whether a is one of the audiences that are accepted.
func (r tokenRules) audienceOK(a string) bool {
	return a != "" && (a == r.audience || slices.Contains(r.extraAudiences, a))
}

// check applies the rules of the design: iss, aud (and azp), exp, iat, nbf with
// 60 seconds of skew, nonce, sub.
func (r tokenRules) check(c rawClaims, now time.Time) error {
	if !slices.Contains(r.issuers, c.iss) || c.iss == "" {
		return invalid("issuer")
	}
	if r.audience == "" || !slices.ContainsFunc(c.aud, r.audienceOK) {
		return invalid("audience")
	}
	// OpenID Connect Core 3.1.3.7: with several audiences azp is needed, and
	// when it is there it names a client that is ours. A Google token of an
	// Android or iOS app has the web client as aud and the app as azp.
	if (len(c.aud) > 1 && c.azp == "") || (c.azp != "" && !r.audienceOK(c.azp)) {
		return invalid("authorized party")
	}
	if c.exp.IsZero() || now.After(c.exp.Add(clockSkew)) {
		return invalid("expired or no expiry")
	}
	if c.iat.IsZero() || c.iat.After(now.Add(clockSkew)) {
		return invalid("issued in the future or no issue time")
	}
	if !c.nbf.IsZero() && c.nbf.After(now.Add(clockSkew)) {
		return invalid("not valid yet")
	}
	if r.nonce == "" || c.nonce == "" || (!sameNonce(c.nonce, r.nonce) && (r.altNonce == "" || !sameNonce(c.nonce, r.altNonce))) {
		return invalid("nonce")
	}
	if !validSubject(c.sub) {
		return invalid("subject")
	}
	return nil
}

func sameNonce(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func validSubject(s string) bool {
	if s == "" || len(s) > maxSubject || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// claims turns checked raw claims into the claims of the layer.
func (c rawClaims) claims() Claims {
	out := Claims{Subject: c.sub, Name: cleanName(c.name), EmailVerified: c.emailVerified, PrivateEmail: c.privateEmail, AuthTime: c.authTime, Expires: c.exp,
		HostedDomain: strings.ToLower(strings.TrimSpace(c.hd))}
	if strings.TrimSpace(c.email) != "" {
		out.Email = identity.Normalize(c.email)
	}
	return out
}

// CleanName is cleanName for a display name that is not signed, such as the
// one that a native app sends: see cleanName.
func CleanName(s string) string { return cleanName(s) }

// cleanName makes a display name safe to store and show: no control or invisible
// characters, trimmed, at most 200 characters.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || (!unicode.IsPrint(r) && r != ' ') {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxNameRunes {
		s = string(r[:maxNameRunes])
	}
	return strings.TrimSpace(s)
}

// verifier validates the ID tokens of one provider.
type verifier struct {
	keys    *jwksCache
	issuers []string
	now     func() time.Time
	// algs are the signature algorithms that are accepted. Nil means RS256 only.
	algs []jose.SignatureAlgorithm
	// microsoft makes xms_edov count as a verified address when the token has
	// no email_verified claim (Microsoft Entra ID).
	microsoft bool
	// msIssuer is the issuer template of Microsoft ({tid} is the tid claim).
	// It replaces issuers: the token is from the directory of its tid, and that
	// directory has to be one that the tenant setting allows. An address counts
	// as verified only by xms_edov or email_verified, or for a personal account.
	msIssuer string
}

var rs256 = []jose.SignatureAlgorithm{jose.RS256}

// verify checks the signature (by default RS256 only, key by kid) and the
// rules, and returns the claims.
func (v *verifier) verify(ctx context.Context, raw, audience, nonce string) (Claims, error) {
	return v.verifyWith(ctx, raw, tokenRules{audience: audience, nonce: nonce})
}

// verifyWith is verify with the audience and nonce rules of the caller. The
// issuers are the ones of the provider.
func (v *verifier) verifyWith(ctx context.Context, raw string, rules tokenRules) (Claims, error) {
	payload, err := v.payload(ctx, raw)
	if err != nil {
		return Claims{}, err
	}
	rc, err := decodeClaims(payload)
	if err != nil {
		return Claims{}, err
	}
	rules.issuers = v.issuers
	if v.msIssuer != "" {
		if !microsoftTenantMatches(rules.microsoftTenant, rc.tid) {
			return Claims{}, invalid("directory")
		}
		rules.issuers = []string{strings.ReplaceAll(v.msIssuer, "{tid}", rc.tid)}
	}
	if err := rules.check(rc, v.now()); err != nil {
		return Claims{}, err
	}
	claims := rc.claims()
	if v.msIssuer != "" {
		claims.EmailVerified = microsoftVerified(rc)
	}
	if v.microsoft && !rc.verifiedSet && rc.xmsEdov {
		claims.EmailVerified = true
	}
	return claims, nil
}

// payload checks the signature of a token (RS256 only, key by kid) and returns
// the payload. Nothing in it is checked yet.
func (v *verifier) payload(ctx context.Context, raw string) ([]byte, error) {
	if raw == "" || len(raw) > maxIDToken {
		return nil, invalid("no token or token too large")
	}
	algs := v.algs
	if algs == nil {
		algs = rs256
	}
	sig, err := jose.ParseSignedCompact(raw, algs)
	if err != nil || len(sig.Signatures) != 1 {
		return nil, invalid("token is not a JWS with an accepted algorithm")
	}
	kid := sig.Signatures[0].Header.KeyID
	if kid == "" {
		return nil, invalid("no key id")
	}
	key, err := v.keys.key(ctx, kid)
	if err != nil {
		return nil, err
	}
	// A key that names an algorithm is used for that one only.
	if key.alg != "" && string(key.alg) != sig.Signatures[0].Header.Algorithm {
		return nil, invalid("key and algorithm do not fit")
	}
	payload, err := sig.Verify(key.key)
	if err != nil {
		return nil, invalid("signature")
	}
	return payload, nil
}
