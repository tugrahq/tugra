package password

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func FuzzHashAndVerify(f *testing.F) {
	for _, seed := range []string{"", "a", "correct horse", "pässwörd", "\x00", "\xff\xfe", strings.Repeat("x", 1000), "$argon2id$"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, p string) {
		h, err := Hash(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := Verify(context.Background(), h, p)
		if err != nil || !ok {
			t.Fatalf("a password does not verify against its own hash: %v", err)
		}
		if ok, _ := Verify(context.Background(), h, p+"x"); ok {
			t.Fatal("another password verified")
		}
	})
}

// FuzzVerifyStored feeds Verify damaged stored hashes. Inputs with high cost
// parameters are skipped, so that one input cannot take long.
func FuzzVerifyStored(f *testing.F) {
	f.Add("m=8,t=1,p=1", "c2FsdHNhbHRzYWx0c2FsdA", "")
	f.Add("m=8,t=1,p=1", "!", "!")
	f.Add("m=99999999999,t=1,p=1", "", "")
	f.Add("m=,t=,p=", "", "")
	f.Fuzz(func(t *testing.T, params, salt, key string) {
		var m, tt, p uint32
		if n, _ := fmt.Sscanf(params, "m=%d,t=%d,p=%d", &m, &tt, &p); n == 3 && (m > 64 || tt > 2 || p > 2) {
			t.Skip("too costly for a fuzz run")
		}
		ok, _ := Verify(context.Background(), "$argon2id$v=19$"+params+"$"+salt+"$"+key, "password")
		if ok {
			t.Fatal("a made-up hash verified")
		}
	})
}
