package idp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	appleSecretLife  = 30 * time.Minute // exp of the client secret
	appleSecretReuse = 15 * time.Minute // a secret is reused while it is younger than this
	maxAppleSecrets  = 64
	maxAppleUserForm = 16 << 10 // the callback body is at most 16 KB
)

// NewApple returns the Apple provider with the given endpoints. The callback
// is a form_post, and the client secret is a short-lived ES256 JWT made from
// the team id, the key id and the .p8 key.
func NewApple(ep Endpoints, client *http.Client, opts ...Option) Provider {
	p := newProvider("apple", "form_post", appleScopes, applePKCE, nil, ep, client, collect(opts))
	p.hashedNonce = true
	o := collect(opts)
	maker := newAppleSecretMaker()
	p.clientAuth = func(cfg ClientConfig, form url.Values, _ http.Header) error {
		s, err := maker.secret(cfg, o.now())
		if err != nil {
			return err
		}
		form.Set("client_secret", s)
		return nil
	}
	return appleProvider{p}
}

// ValidatePrivateKey checks the content of an Apple .p8 file: one PKCS#8 PEM
// block with an EC P-256 key. The error says only that the key is not valid.
func ValidatePrivateKey(pemKey []byte) error {
	_, err := parsePrivateKey(pemKey)
	return err
}

func parsePrivateKey(pemKey []byte) (*ecdsa.PrivateKey, error) {
	block, rest := pem.Decode(pemKey)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrInvalidKey
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrInvalidKey
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, ErrInvalidKey
	}
	return ec, nil
}

// appleSecretMaker makes the client secrets and keeps them in memory for a
// short time. It never stores the private key: the cache key is a hash.
type appleSecretMaker struct {
	mu    sync.Mutex
	cache map[[32]byte]cachedSecret
}

type cachedSecret struct {
	jwt  string
	made time.Time
}

func newAppleSecretMaker() *appleSecretMaker {
	return &appleSecretMaker{cache: map[[32]byte]cachedSecret{}}
}

func (m *appleSecretMaker) size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.cache)
}

func cacheKey(cfg ClientConfig) [32]byte {
	h := sha256.New()
	for _, part := range [][]byte{[]byte(cfg.ClientID), []byte(cfg.TeamID), []byte(cfg.KeyID), cfg.PrivateKey} {
		var n [4]byte
		n[0], n[1], n[2], n[3] = byte(len(part)>>24), byte(len(part)>>16), byte(len(part)>>8), byte(len(part))
		h.Write(n[:])
		h.Write(part)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// secret returns the client secret JWT for cfg: header ES256 with the key id;
// claims iss (team id), iat, exp (30 minutes), aud, sub (client id).
func (m *appleSecretMaker) secret(cfg ClientConfig, now time.Time) (string, error) {
	if cfg.ClientID == "" || cfg.TeamID == "" || cfg.KeyID == "" {
		return "", ErrBadClient
	}
	key := cacheKey(cfg)
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.cache[key]; ok && !now.Before(c.made) && now.Sub(c.made) < appleSecretReuse {
		return c.jwt, nil
	}
	priv, err := parsePrivateKey(cfg.PrivateKey)
	if err != nil {
		return "", err
	}
	signer, err := jose.NewSigner(
		jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: priv, KeyID: cfg.KeyID}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return "", ErrInvalidKey
	}
	s, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: cfg.TeamID, Subject: cfg.ClientID, Audience: jwt.Audience{appleAudience},
		IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(appleSecretLife)),
	}).Serialize()
	if err != nil {
		return "", ErrInvalidKey
	}
	if len(m.cache) >= maxAppleSecrets {
		for k, c := range m.cache {
			if now.Sub(c.made) >= appleSecretReuse {
				delete(m.cache, k)
			}
		}
		if len(m.cache) >= maxAppleSecrets {
			clear(m.cache)
		}
	}
	m.cache[key] = cachedSecret{jwt: s, made: now}
	return s, nil
}

// ParseAppleUser reads the form field "user" that Apple posts to the callback
// at the first sign-in of a person, and returns the display name. The field is
// NOT signed: it is untrusted input. Use the result only as the display name of
// a user that is being created, never for an email address or for linking. An
// invalid field gives "".
func ParseAppleUser(raw string) string {
	if raw == "" || len(raw) > maxAppleUserForm {
		return ""
	}
	var u struct {
		Name *struct {
			FirstName string `json:"firstName"`
			LastName  string `json:"lastName"`
		} `json:"name"`
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&u); err != nil {
		return ""
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ""
	}
	if u.Name == nil {
		return ""
	}
	var parts []string
	for _, p := range []string{u.Name.FirstName, u.Name.LastName} {
		if p = cleanName(p); p != "" {
			parts = append(parts, p)
		}
	}
	return cleanName(strings.Join(parts, " "))
}
