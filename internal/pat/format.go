// Package pat makes and checks personal access tokens: long-lived keys that a
// user makes for scripts and tools. A token reads tgt_pat_<id>_<secret>. The id
// is looked up in the database, and only the SHA-256 of the secret is stored.
package pat

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"strings"
)

const (
	// Prefix starts every token, so that a secret scanner can find it. Register
	// the pattern tgt_pat_[a-z2-7]{16}_[a-z2-7]{52}.
	Prefix = "tgt_pat_"

	idLength     = 16
	secretLength = 52
	idBytes      = 10
	secretBytes  = 32
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Generate returns a new token: its id, its secret and the whole text that the user
// keeps. The secret is long and random, so a plain SHA-256 is enough to store.
func Generate() (id, secret, token string) {
	id, secret = random(idBytes), random(secretBytes)
	return id, secret, Prefix + id + "_" + secret
}

func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return strings.ToLower(encoding.EncodeToString(b))
}

// Hash returns what is stored of a secret.
func Hash(secret string) []byte {
	sum := sha256.Sum256([]byte(secret))
	return sum[:]
}

// Looks reports whether the bearer token is meant as a personal access token:
// it starts with the prefix. A JWT never does, so the check comes first and
// costs nothing.
func Looks(bearer string) bool { return strings.HasPrefix(bearer, Prefix) }

// Parse splits a token into its id and its secret. It accepts nothing but the
// exact form, so that what reaches the database is a well-formed id.
func Parse(token string) (id, secret string, ok bool) {
	rest, found := strings.CutPrefix(token, Prefix)
	if !found || len(rest) != idLength+1+secretLength || rest[idLength] != '_' {
		return "", "", false
	}
	id, secret = rest[:idLength], rest[idLength+1:]
	if !base32Text(id) || !base32Text(secret) {
		return "", "", false
	}
	return id, secret, true
}

func base32Text(s string) bool {
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}
