// Package encrypt protects the secrets Tugra stores and has to read back.
package encrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
)

// A ciphertext is: version, id of the encryption key, nonce, sealed value.
const (
	version = 1
	idSize  = 4
	header  = 1 + idSize
)

// Box encrypts with one encryption key. The key id in a ciphertext only detects
// a wrong or changed key: a Box cannot read values of another key, so the key
// cannot be rotated.
type Box struct {
	key  []byte
	id   []byte
	aead cipher.AEAD
}

// New returns a Box for a 32 byte key.
func New(key []byte) (*Box, error) {
	if len(key) != 32 {
		return nil, errors.New("the encryption key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(key)
	return &Box{key: slices.Clone(key), id: sum[:idSize], aead: aead}, nil
}

// Derive returns a 32 byte key for purpose, so that a part of Tugra that needs
// a secret of its own does not use the encryption key itself. Another purpose
// gives an unrelated key.
func (b *Box) Derive(purpose string) []byte {
	mac := hmac.New(sha256.New, b.key)
	mac.Write([]byte("tugra/derive/" + purpose))
	return mac.Sum(nil)
}

// Seal encrypts plaintext. use names what the value belongs to; Open needs the
// same name, so a ciphertext copied to another row does not decrypt.
func (b *Box) Seal(plaintext []byte, use string) []byte {
	out := append([]byte{version}, b.id...)
	return b.aead.Seal(out, nil, plaintext, []byte(use))
}

// Open decrypts a value sealed for use.
func (b *Box) Open(sealed []byte, use string) ([]byte, error) {
	if len(sealed) < header+b.aead.Overhead() || sealed[0] != version {
		return nil, errors.New("not an encrypted value")
	}
	if !slices.Equal(sealed[1:header], b.id) {
		return nil, errors.New("the value was encrypted with another TUGRA_ENCRYPTION_KEY")
	}
	plaintext, err := b.aead.Open(nil, nil, sealed[header:], []byte(use))
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt: %w", err)
	}
	return plaintext, nil
}
