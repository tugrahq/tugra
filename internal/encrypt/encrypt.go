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

// Box holds the encryption keys. The first one encrypts. All of them decrypt:
// the key id in a ciphertext picks the key, which is how the key is rotated.
type Box struct {
	keys []entry
}

type entry struct {
	key  []byte
	id   []byte
	aead cipher.AEAD
}

// New returns a Box for 32 byte keys: current encrypts, and decryptOnly are the
// other keys whose values it can still read. A key that is named twice counts
// once.
func New(current []byte, decryptOnly ...[]byte) (*Box, error) {
	b := &Box{}
	for _, key := range append([][]byte{current}, decryptOnly...) {
		if len(key) != 32 {
			return nil, errors.New("an encryption key must be 32 bytes")
		}
		sum := sha256.Sum256(key)
		if known := b.find(sum[:idSize]); known != nil {
			if !hmac.Equal(known.key, key) {
				return nil, errors.New("two encryption keys have the same key id, make another key")
			}
			continue
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		b.keys = append(b.keys, entry{key: slices.Clone(key), id: sum[:idSize], aead: aead})
	}
	return b, nil
}

func (b *Box) find(id []byte) *entry {
	for i := range b.keys {
		if slices.Equal(b.keys[i].id, id) {
			return &b.keys[i]
		}
	}
	return nil
}

// CurrentPrefix is how every value that Seal returns now begins. A stored value
// that begins differently was encrypted with another key.
func (b *Box) CurrentPrefix() []byte {
	return append([]byte{version}, b.keys[0].id...)
}

// Prefixes is how the values of every configured key begin, the current key
// first. A stored value that begins with none of them cannot be read.
func (b *Box) Prefixes() [][]byte {
	out := make([][]byte, len(b.keys))
	for i, k := range b.keys {
		out[i] = append([]byte{version}, k.id...)
	}
	return out
}

// Derive returns a 32 byte key for purpose, so that a part of Tugra that needs
// a secret of its own does not use the encryption key itself. Another purpose
// gives an unrelated key. It comes from the current key, so it changes when the
// key is rotated.
func (b *Box) Derive(purpose string) []byte {
	return derive(b.keys[0].key, purpose)
}

// DeriveAll returns the derived key of every key, the current one first. It is
// for what has to be verified while replicas do not agree on the current key.
func (b *Box) DeriveAll(purpose string) [][]byte {
	out := make([][]byte, len(b.keys))
	for i, k := range b.keys {
		out[i] = derive(k.key, purpose)
	}
	return out
}

func derive(key []byte, purpose string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("tugra/derive/" + purpose))
	return mac.Sum(nil)
}

// Seal encrypts plaintext with the current key. use names what the value
// belongs to; Open needs the same name, so a ciphertext copied to another row
// does not decrypt.
func (b *Box) Seal(plaintext []byte, use string) []byte {
	return b.keys[0].aead.Seal(b.CurrentPrefix(), nil, plaintext, []byte(use))
}

// Open decrypts a value sealed for use.
func (b *Box) Open(sealed []byte, use string) ([]byte, error) {
	if len(sealed) < header+b.keys[0].aead.Overhead() || sealed[0] != version {
		return nil, errors.New("not an encrypted value")
	}
	k := b.find(sealed[1:header])
	if k == nil {
		return nil, errors.New("the value was encrypted with a key that is not configured: set it as TUGRA_ENCRYPTION_KEY or in TUGRA_ENCRYPTION_DECRYPT_KEYS")
	}
	plaintext, err := k.aead.Open(nil, nil, sealed[header:], []byte(use))
	if err != nil {
		return nil, fmt.Errorf("cannot decrypt: %w", err)
	}
	return plaintext, nil
}
