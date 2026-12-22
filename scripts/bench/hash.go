package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/crypto/argon2"
)

var b64 = base64.RawStdEncoding

// phc builds a hash in the format of internal/password, with another cost.
func phc(password string, m, t uint32) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	key := argon2.IDKey([]byte(password), salt, t, m, 1, 32)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=1$%s$%s", argon2.Version, m, t, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// mkhash prints a hash of BENCH_PASSWORD. Tugra checks a stored hash with the
// cost that it names, so this is how the benchmark moves the cost of sign-in.
func mkhash(args []string) error {
	fs := flag.NewFlagSet("mkhash", flag.ExitOnError)
	m := fs.Uint("m", 19*1024, "memory in KiB")
	t := fs.Uint("t", 2, "passes")
	_ = fs.Parse(args)
	pw := os.Getenv("BENCH_PASSWORD")
	if pw == "" {
		return fmt.Errorf("set BENCH_PASSWORD")
	}
	fmt.Println(phc(pw, uint32(*m), uint32(*t)))
	return nil
}

// hashCost times argon2id for several costs without Tugra: the time of one
// hash on one core, and hashes per second with as many workers as cores.
func hashCost(args []string) error {
	fs := flag.NewFlagSet("hash", flag.ExitOnError)
	procs := fs.Int("procs", runtime.NumCPU(), "workers (cores of the machine class)")
	n := fs.Int("n", 30, "hashes per setting")
	_ = fs.Parse(args)
	fmt.Println("| Memory | Passes | One hash ms | Hashes/s with", *procs, "workers |")
	fmt.Println("|---:|---:|---:|---:|")
	for _, c := range []struct{ m, t uint32 }{{19 * 1024, 2}, {19 * 1024, 3}, {46 * 1024, 1}, {46 * 1024, 2}, {64 * 1024, 3}, {128 * 1024, 3}} {
		var one []time.Duration
		for range *n {
			t0 := time.Now()
			phc("benchmark", c.m, c.t)
			one = append(one, time.Since(t0))
		}
		slices.Sort(one)
		var wg sync.WaitGroup
		t0 := time.Now()
		per := *n
		for range *procs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range per {
					phc("benchmark", c.m, c.t)
				}
			}()
		}
		wg.Wait()
		rate := float64(*procs**n) / time.Since(t0).Seconds()
		fmt.Printf("| %d MiB | %d | %s | %.0f |\n", c.m/1024, c.t, ms(one[len(one)/2]), rate)
	}
	return nil
}

// verifyCost times what an application does for each request when it checks an
// access token without calling Tugra: parse, check the signature, read claims.
func verifyCost(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	d := fs.Duration("duration", 3*time.Second, "time")
	_ = fs.Parse(args)
	e, err := loadEnv()
	if err != nil {
		return err
	}
	ctx := context.Background()
	c := newHTTP(1, false)
	t, err := e.signIn(ctx, c, userLogin(0), "10.250.0.8")
	if err != nil {
		return err
	}
	req, _ := newGet(ctx, e.issuer()+"/.well-known/jwks.json")
	status, body, err := do(c, req)
	if err := expect(status, body, err); err != nil {
		return err
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(body, &set); err != nil || len(set.Keys) == 0 {
		return fmt.Errorf("no keys: %v", err)
	}
	verify := func() error {
		tok, err := jwt.ParseSigned(t.Access, []jose.SignatureAlgorithm{jose.RS256})
		if err != nil {
			return err
		}
		var claims jwt.Claims
		if err := tok.Claims(set.Keys[0], &claims); err != nil {
			return err
		}
		return claims.Validate(jwt.Expected{Issuer: e.issuer(), Time: time.Now()})
	}
	if err := verify(); err != nil {
		return fmt.Errorf("the token does not verify: %w", err)
	}
	var n int
	start := time.Now()
	for time.Since(start) < *d {
		if err := verify(); err != nil {
			return err
		}
		n++
	}
	per := time.Since(start) / time.Duration(n)
	fmt.Printf("%d us per token on one core, %.0f tokens/s per core (RS256 signature, claims, issuer and expiry)\n",
		per.Microseconds(), float64(n)/time.Since(start).Seconds())
	return nil
}
