package onetime

import (
	"bytes"
	"testing"
)

func FuzzParse(f *testing.F) {
	good := newToken()
	for _, seed := range []string{good, good[:len(good)-1], good + "=", "", "A", "////", "\x00", "-_-_", string(make([]byte, 64))} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		h, ok := parse(token)
		if ok && (len(h) != 32 || !bytes.Equal(h, hash(token))) {
			t.Fatalf("parse(%q) = %x", token, h)
		}
		// A token that was accepted is exactly the canonical form.
		if ok && len(token) != 43 {
			t.Fatalf("accepted a token of %d characters", len(token))
		}
	})
}
