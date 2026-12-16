// Package password hashes and verifies passwords with argon2id.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"runtime"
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

var (
	encoding = base64.RawStdEncoding
	// Each hash takes 19 MiB and a CPU core, so no more run at once than
	// there are cores. Further callers wait.
	slots = make(chan struct{}, runtime.GOMAXPROCS(0))
)

// derive runs argon2id once a slot is free.
func derive(ctx context.Context, password string, salt []byte, t, m uint32, p uint8) ([]byte, error) {
	select {
	case slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-slots }()
	return argon2.IDKey([]byte(password), salt, t, m, p, keyLen), nil
}

// Hash returns the argon2id hash of password in PHC string format.
func Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLen)
	_, _ = rand.Read(salt) // never fails
	key, err := derive(ctx, password, salt, passes, memory, threads)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memory, passes, threads, encoding.EncodeToString(salt), encoding.EncodeToString(key)), nil
}

// Verify reports whether password matches hash. It returns an error only when
// ctx ends before the hash could be computed.
func Verify(ctx context.Context, hash, password string) (bool, error) {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false, nil
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil ||
		m > maxMemory || t < 1 || t > maxPasses || p < 1 {
		return false, nil
	}
	salt, errSalt := encoding.DecodeString(parts[4])
	want, errKey := encoding.DecodeString(parts[5])
	if errSalt != nil || errKey != nil || len(want) != keyLen {
		return false, nil
	}
	got, err := derive(ctx, password, salt, t, m, p)
	if err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}
