package idp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/tugrahq/tugra/internal/egress"
)

// Rules of the key cache.
const (
	minKeyTTL     = 5 * time.Minute
	maxKeyTTL     = 24 * time.Hour
	defaultKeyTTL = time.Hour
	refetchGap    = time.Minute    // at most one fetch a minute, for all callers
	staleLimit    = 24 * time.Hour // cached keys are not used longer than this after the fetch
	maxKeys       = 20             // keys kept from one document
	minRSABits    = 2048
)

// keyRules are the rules for the keys of one kind of provider: how long they
// are cached, how many there may be and which algorithms they may be used for.
type keyRules struct {
	minTTL, maxTTL, defaultTTL time.Duration
	maxKeys                    int
	// refuseExcess refuses a document with more than maxKeys keys. Without it
	// the first maxKeys are kept.
	refuseExcess bool
	algs         []jose.SignatureAlgorithm
}

// fixedKeys are the rules for Google and Apple. oidcKeys are the rules for a
// generic OpenID Connect provider of a tenant, whose keys are administered by
// somebody else: a shorter cache, a hard cap, and three algorithms.
var (
	fixedKeys = keyRules{minTTL: minKeyTTL, maxTTL: maxKeyTTL, defaultTTL: defaultKeyTTL, maxKeys: maxKeys,
		algs: []jose.SignatureAlgorithm{jose.RS256}}
	oidcKeys = keyRules{minTTL: time.Minute, maxTTL: time.Hour, defaultTTL: 15 * time.Minute, maxKeys: 100, refuseExcess: true,
		algs: []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.PS256}}
)

func (r keyRules) allows(a jose.SignatureAlgorithm) bool { return slices.Contains(r.algs, a) }

// keySet is the result of one fetch of the JWKS. The keys are *rsa.PublicKey or
// *ecdsa.PublicKey (P-256). algs holds the algorithm that a key names, if it
// names one: the key is used for that algorithm only.
type keySet struct {
	keys map[string]crypto.PublicKey
	algs map[string]jose.SignatureAlgorithm
	ttl  time.Duration
}

// ttlFromHeader reads the cache lifetime from Cache-Control: max-age, bounded
// to 5 minutes at least and 24 hours at most. "no-cache" and "no-store" take
// the minimum: the keys are still cached, but not for long.
func ttlFromHeader(h http.Header) time.Duration { return ttlWith(h, fixedKeys) }

// ttlWith is ttlFromHeader with the bounds of r.
func ttlWith(h http.Header, r keyRules) time.Duration {
	cc := strings.ToLower(h.Get("Cache-Control"))
	if cc == "" {
		return r.defaultTTL
	}
	ttl := r.defaultTTL
	for _, d := range strings.Split(cc, ",") {
		d = strings.TrimSpace(d)
		switch {
		case d == "no-store" || d == "no-cache":
			return r.minTTL
		case strings.HasPrefix(d, "max-age="):
			if n, err := strconv.ParseInt(d[len("max-age="):], 10, 64); err == nil {
				if n > int64(r.maxTTL/time.Second) {
					n = int64(r.maxTTL / time.Second)
				}
				if n < 0 {
					n = 0
				}
				ttl = time.Duration(n) * time.Second
			}
		}
	}
	return min(max(ttl, r.minTTL), r.maxTTL)
}

// parseJWKS reads the keys of a document for Google and Apple: see parseKeys.
func parseJWKS(doc []byte) (keySet, error) { return parseKeys(doc, fixedKeys) }

// parseKeys reads the keys of a document. Keys that are not usable are skipped
// (not RSA or P-256, an RSA key under 2048 bits, no kid, another use, an
// algorithm that the rules do not allow or that does not fit the key); at most
// r.maxKeys are kept, or the document is refused if r says so. A document
// without a usable key is an error: the provider is broken and nothing may be
// trusted from it.
func parseKeys(doc []byte, r keyRules) (keySet, error) {
	var raw struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(doc, &raw); err != nil {
		return keySet{}, unavailableClass(egress.BadResponse, "keys document is not valid")
	}
	if r.refuseExcess && len(raw.Keys) > r.maxKeys {
		return keySet{}, unavailableClass(egress.BadResponse, "keys document has too many keys")
	}
	ks := keySet{keys: map[string]crypto.PublicKey{}, algs: map[string]jose.SignatureAlgorithm{}}
	for _, k := range raw.Keys {
		if len(ks.keys) >= r.maxKeys {
			break
		}
		var key jose.JSONWebKey
		if err := json.Unmarshal(k, &key); err != nil || key.KeyID == "" || !key.Valid() || !key.IsPublic() || (key.Use != "" && key.Use != "sig") {
			continue
		}
		alg := jose.SignatureAlgorithm(key.Algorithm)
		if alg != "" && !r.allows(alg) {
			continue
		}
		if !keyFits(key.Key, alg, r) {
			continue
		}
		if _, dup := ks.keys[key.KeyID]; !dup {
			ks.keys[key.KeyID] = key.Key
			if alg != "" {
				ks.algs[key.KeyID] = alg
			}
		}
	}
	if len(ks.keys) == 0 {
		return keySet{}, unavailableClass(egress.BadResponse, "no usable key")
	}
	return ks, nil
}

// keyFits says whether key may be used under the rules, and for alg if it names one.
func keyFits(key crypto.PublicKey, alg jose.SignatureAlgorithm, r keyRules) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < minRSABits || (alg != "" && alg != jose.RS256 && alg != jose.PS256) {
			return false
		}
		return r.allows(jose.RS256) || r.allows(jose.PS256)
	case *ecdsa.PublicKey:
		return k.Curve == elliptic.P256() && (alg == "" || alg == jose.ES256) && r.allows(jose.ES256)
	}
	return false
}

// jwksCache holds the keys of one provider.
type jwksCache struct {
	fetch func(context.Context) (keySet, error)
	now   func() time.Time

	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	algs      map[string]jose.SignatureAlgorithm
	fetchedAt time.Time // of the keys held
	expires   time.Time
	lastTry   time.Time // of the last fetch, successful or not
	inflight  *flight
}

// cachedKey is a key of the cache with the algorithm that it names, if it names one.
type cachedKey struct {
	key crypto.PublicKey
	alg jose.SignatureAlgorithm
}

type flight struct {
	done chan struct{}
	err  error
}

func newJWKSCache(fetch func(context.Context) (keySet, error), now func() time.Time) *jwksCache {
	return &jwksCache{fetch: fetch, now: now}
}

// key returns the key with the id kid. An unknown kid makes one refetch, at
// most once a minute for everybody, which is how a rotation is followed. When
// the fetch fails, keys that were fetched less than 24 hours ago stay usable.
func (c *jwksCache) key(ctx context.Context, kid string) (cachedKey, error) {
	for {
		c.mu.Lock()
		now := c.now()
		k, known := c.keys[kid]
		alg := c.algs[kid]
		fresh := c.keys != nil && now.Before(c.expires)
		usable := c.keys != nil && now.Sub(c.fetchedAt) < staleLimit
		if known && fresh {
			c.mu.Unlock()
			return cachedKey{k, c.algs[kid]}, nil
		}
		f := c.inflight
		if f == nil && (c.lastTry.IsZero() || now.Sub(c.lastTry) >= refetchGap) {
			f = &flight{done: make(chan struct{})}
			c.inflight, c.lastTry = f, now
			go c.run(f)
		}
		if f != nil { // a fetch is running, ours or another one: wait for it, then look again
			c.mu.Unlock()
			select {
			case <-f.done:
				continue
			case <-ctx.Done():
				return cachedKey{}, unavailable("waiting for the keys was cut short")
			}
		}
		c.mu.Unlock()
		switch {
		case known && usable: // expired and no fetch allowed yet, or the fetch failed: the old key still counts
			return cachedKey{k, alg}, nil
		case fresh: // a complete, fresh set without this kid
			return cachedKey{}, invalid("unknown key id")
		default:
			return cachedKey{}, unavailable("keys cannot be fetched")
		}
	}
}

// run fetches with a context of its own, so that a caller that leaves does not
// fail the others that wait for the same fetch.
func (c *jwksCache) run(f *flight) {
	ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	ks, err := c.fetch(ctx)
	c.mu.Lock()
	if err == nil {
		now := c.now()
		c.keys, c.algs, c.fetchedAt, c.expires = ks.keys, ks.algs, now, now.Add(ks.ttl)
	}
	f.err = err
	c.inflight = nil
	c.mu.Unlock()
	close(f.done)
}
