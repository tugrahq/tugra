package encrypt_test

import (
	"bytes"
	"testing"

	"github.com/tugrahq/tugra/internal/encrypt"
)

var (
	key   = bytes.Repeat([]byte{1}, 32)
	other = bytes.Repeat([]byte{2}, 32)
)

func box(t *testing.T, key []byte, others ...[]byte) *encrypt.Box {
	t.Helper()
	b, err := encrypt.New(key, others...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealOpen(t *testing.T) {
	secret := []byte("private key")
	sealed := box(t, key).Seal(secret, "a/1")
	if bytes.Contains(sealed, secret) {
		t.Fatal("the secret is readable")
	}
	if bytes.Equal(sealed, box(t, key).Seal(secret, "a/1")) {
		t.Fatal("two ciphertexts of one secret are equal")
	}
	got, err := box(t, key).Open(sealed, "a/1")
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Open = %q, %v", got, err)
	}
}

func TestOpenRejects(t *testing.T) {
	sealed := box(t, key).Seal([]byte("private key"), "a/1")
	changed := bytes.Clone(sealed)
	changed[len(changed)-1] ^= 1
	for name, c := range map[string]struct {
		box    *encrypt.Box
		sealed []byte
		use    string
		want   string
	}{
		"another key":   {box(t, other), sealed, "a/1", "a key that is not configured"},
		"moved":         {box(t, key), sealed, "b/1", "cannot decrypt"},
		"changed":       {box(t, key), changed, "a/1", "cannot decrypt"},
		"too short":     {box(t, key), sealed[:3], "a/1", "not an encrypted value"},
		"empty":         {box(t, key), nil, "a/1", "not an encrypted value"},
		"unknown shape": {box(t, key), append([]byte{9}, sealed[1:]...), "a/1", "not an encrypted value"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := c.box.Open(c.sealed, c.use)
			if err == nil || !bytes.Contains([]byte(err.Error()), []byte(c.want)) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestRotationOpensValuesOfEveryKey(t *testing.T) {
	old := box(t, key).Seal([]byte("old value"), "a/1")
	rotated := box(t, other, key)
	got, err := rotated.Open(old, "a/1")
	if err != nil || string(got) != "old value" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	// Only the first key encrypts.
	sealed := rotated.Seal([]byte("new value"), "a/1")
	if _, err := box(t, key).Open(sealed, "a/1"); err == nil {
		t.Fatal("a decrypt-only key encrypted a value")
	}
	if got, err := box(t, other).Open(sealed, "a/1"); err != nil || string(got) != "new value" {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if !bytes.HasPrefix(sealed, rotated.CurrentPrefix()) || bytes.HasPrefix(old, rotated.CurrentPrefix()) {
		t.Fatal("CurrentPrefix does not tell the values of the first key from others")
	}
}

func TestDeriveAll(t *testing.T) {
	got := box(t, other, key).DeriveAll("one")
	if len(got) != 2 || !bytes.Equal(got[0], box(t, other).Derive("one")) || !bytes.Equal(got[1], box(t, key).Derive("one")) {
		t.Fatal("DeriveAll must give the derived key of every key, the first key first")
	}
	// A key that is named twice counts once.
	if len(box(t, key, key).DeriveAll("one")) != 1 {
		t.Fatal("a repeated key was kept twice")
	}
}

func TestNewRejectsShortKey(t *testing.T) {
	if _, err := encrypt.New(key[:16]); err == nil {
		t.Fatal("a 16 byte key was accepted")
	}
	if _, err := encrypt.New(key, other[:16]); err == nil {
		t.Fatal("a 16 byte decrypt key was accepted")
	}
}

func TestDeriveIsStableAndSeparated(t *testing.T) {
	a := box(t, key).Derive("one")
	if len(a) != 32 || !bytes.Equal(a, box(t, key).Derive("one")) {
		t.Fatal("the derived key is not stable")
	}
	if bytes.Equal(a, box(t, key).Derive("two")) || bytes.Equal(a, box(t, other).Derive("one")) {
		t.Fatal("the derived key does not depend on the purpose and the key")
	}
	if bytes.Equal(a, key) {
		t.Fatal("the derived key is the encryption key")
	}
}

func TestPrefixesAreTheBeginningOfEveryKeysValues(t *testing.T) {
	a, b := key, other
	box, err := encrypt.New(a, b, a)
	if err != nil {
		t.Fatal(err)
	}
	prefixes := box.Prefixes()
	if len(prefixes) != 2 || !bytes.Equal(prefixes[0], box.CurrentPrefix()) {
		t.Fatalf("prefixes = %x", prefixes)
	}
	other, err := encrypt.New(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(other.Seal([]byte("x"), "use"), prefixes[1]) || bytes.Equal(prefixes[0], prefixes[1]) {
		t.Error("the second prefix is not how the values of the second key begin")
	}
}
