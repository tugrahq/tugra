package idptest

import (
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"sync"
)

var (
	poolMu sync.Mutex
	pool   []*rsa.PrivateKey
)

// rsaKey returns the i-th key of a pool that is shared by all fakes of the
// process, so that a test run generates a handful of keys and not hundreds.
func rsaKey(i int) *rsa.PrivateKey {
	poolMu.Lock()
	defer poolMu.Unlock()
	for len(pool) <= i {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		pool = append(pool, k)
	}
	return pool[i]
}

// weakPublicKey is an RSA public key of 1024 bits, for the defect that serves
// only keys that are too small. It is not generated: a random odd number of
// that size is enough to be parsed and refused by size.
func weakPublicKey() *rsa.PublicKey {
	n := make([]byte, 128)
	_, _ = rand.Read(n)
	n[0] |= 0x80
	n[len(n)-1] |= 1
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
}
