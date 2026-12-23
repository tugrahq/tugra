package idptest

import (
	"crypto/rand"
	"crypto/rsa"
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

var (
	weakOnce sync.Once
	weakKey  *rsa.PrivateKey
)

func weakRSAKey() *rsa.PrivateKey {
	weakOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			panic(err)
		}
		weakKey = k
	})
	return weakKey
}
