// Package totptest gives tests a time of their own for the second factor. A
// test that makes a code from the system clock and sends it to a store that
// reads the same clock fails when a 30 second step ends between the two, which
// a busy machine makes likely. With this clock both sides use one moment, in
// the middle of a step, so that the steps around it never change.
package totptest

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // RFC 4226 defines the code with SHA-1
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
	"time"
)

const period = 30

// moment is the middle of the step that the test binary started in. It never
// moves, so a code made for it stays right for as long as the test runs.
var moment = time.Unix(time.Now().Unix()/period*period+period/2, 0)

// Now is the clock for totp.Store.WithClock.
func Now() time.Time { return moment }

// Code is the code that an authenticator app shows steps steps away from Now.
// It does not use the code of the totp package, so that a mistake there shows.
func Code(t testing.TB, secret string, steps int) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(secret, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(moment.Unix()/period+int64(steps))) //nolint:gosec // small
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[offset:offset+4])&0x7fffffff)%1_000_000)
}
