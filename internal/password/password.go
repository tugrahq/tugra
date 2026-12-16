// Package password hashes and verifies passwords with argon2id.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// OWASP's recommended argon2id parameters.
const (
	memory  = 19 * 1024 // KiB
	passes  = 2
	threads = 1
	saltLen = 16
	keyLen  = 32

	maxMemory = 1024 * 1024 // KiB; refuses stored hashes that would exhaust the host
	maxPasses = 16
)

var encoding = base64.RawStdEncoding

// Hash returns the argon2id hash of password in PHC string format.
func Hash(password string) string {
	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt) // never fails
	key := argon2.IDKey([]byte(password), salt, passes, memory, threads, keyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, passes, threads, encoding.EncodeToString(salt), encoding.EncodeToString(key))
}

// Verify reports whether password matches hash.
func Verify(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil ||
		m > maxMemory || t < 1 || t > maxPasses || p < 1 {
		return false
	}
	salt, errSalt := encoding.DecodeString(parts[4])
	want, errKey := encoding.DecodeString(parts[5])
	if errSalt != nil || errKey != nil || len(want) != keyLen {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, t, m, p, keyLen)
	return subtle.ConstantTimeCompare(got, want) == 1
}
