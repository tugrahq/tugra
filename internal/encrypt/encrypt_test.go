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

func box(t *testing.T, key []byte) *encrypt.Box {
	t.Helper()
	b, err := encrypt.New(key)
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
		"another key":   {box(t, other), sealed, "a/1", "another TUGRA_ENCRYPTION_KEY"},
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

func TestNewRejectsShortKey(t *testing.T) {
	if _, err := encrypt.New(key[:16]); err == nil {
		t.Fatal("a 16 byte key was accepted")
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
