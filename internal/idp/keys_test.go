package idp_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// flowWith runs a sign-in with a registry that has the given options.
func flowWith(t *testing.T, f *idptest.Fake, reg idp.Registry, name string) (idp.Claims, error) {
	t.Helper()
	p, _ := reg.Provider(name)
	fl := newFlow(t, f, name)
	fl.p = p
	return fl.run(t)
}

func TestRotationAgainstTheFake(t *testing.T) {
	f := idptest.New(t)
	clk := &fakeClock{t: time.Now()}
	reg := f.Registry(idp.WithClock(clk.now))
	if _, err := flowWith(t, f, reg, "google"); err != nil {
		t.Fatal(err)
	}
	f.Rotate(false) // the provider signs with a new key; the old one stays published
	// Within a minute of the last fetch the unknown kid does not cause a fetch.
	clk.add(30 * time.Second)
	if _, err := flowWith(t, f, reg, "google"); !errors.Is(err, idp.ErrInvalidToken) {
		t.Fatalf("within the minute: %v", err)
	}
	if n := f.Requests("jwks"); n != 1 {
		t.Fatalf("jwks requests = %d", n)
	}
	clk.add(40 * time.Second)
	if _, err := flowWith(t, f, reg, "google"); err != nil {
		t.Fatalf("after the minute: %v", err)
	}
	if n := f.Requests("jwks"); n != 2 {
		t.Fatalf("jwks requests = %d", n)
	}
	// Retiring the old key: a token signed by it would now fail, the new one works.
	f.Rotate(true)
	clk.add(2 * time.Minute)
	if _, err := flowWith(t, f, reg, "google"); err != nil {
		t.Fatalf("after retiring: %v", err)
	}
}

func TestStaleKeysAreUsedWhileTheEndpointIsDown(t *testing.T) {
	f := idptest.New(t)
	f.SetJWKSMaxAge(300)
	clk := &fakeClock{t: time.Now()}
	reg := f.Registry(idp.WithClock(clk.now))
	if _, err := flowWith(t, f, reg, "apple"); err != nil {
		t.Fatal(err)
	}
	f.Set(idptest.JWKS500)
	clk.add(10 * time.Minute) // expired
	if _, err := flowWith(t, f, reg, "apple"); err != nil {
		t.Fatalf("known key, endpoint down: %v", err)
	}
	f.Rotate(true) // now the token has a kid that the cache does not know
	clk.add(2 * time.Minute)
	if _, err := flowWith(t, f, reg, "apple"); !errors.Is(err, idp.ErrUnavailable) {
		t.Fatalf("unknown key, endpoint down: %v", err)
	}
}

func TestConcurrentSignInsShareOneJWKSFetch(t *testing.T) {
	f := idptest.New(t)
	f.RegisterRedirect(redirect)
	reg := f.Registry()
	var wg sync.WaitGroup
	errs := make(chan error, 24)
	for range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, _ := reg.Provider("google")
			cfg := f.Config("google")
			cb, err := f.Authorize(p.AuthURL(idp.AuthParams{ClientID: cfg.ClientID, RedirectURI: redirect, State: "s", Nonce: "n"}))
			if err != nil {
				errs <- err
				return
			}
			_, err = p.Exchange(context.Background(), cfg, cb.Values.Get("code"), redirect, "", "n")
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if n := f.Requests("jwks"); n != 1 {
		t.Fatalf("jwks requests = %d, want 1", n)
	}
}

func TestSlowJWKSIsCutByTheContext(t *testing.T) {
	f := idptest.New(t)
	f.Set(idptest.SlowJWKS)
	f.RegisterRedirect(redirect)
	p, _ := f.Registry().Provider("google")
	cfg := f.Config("google")
	cb, _ := f.Authorize(p.AuthURL(idp.AuthParams{ClientID: cfg.ClientID, RedirectURI: redirect, State: "s", Nonce: "n"}))
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.Exchange(ctx, cfg, cb.Values.Get("code"), redirect, "", "n"); !errors.Is(err, idp.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestObserverSeesTheRequests(t *testing.T) {
	f := idptest.New(t)
	var mu sync.Mutex
	seen := map[string]int{}
	reg := f.Registry(idp.WithObserver(func(provider, endpoint string, d time.Duration) {
		mu.Lock()
		seen[provider+"/"+endpoint]++
		mu.Unlock()
	}))
	if _, err := flowWith(t, f, reg, "apple"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["apple/token"] != 1 || seen["apple/jwks"] != 1 || len(seen) != 2 {
		t.Fatalf("seen = %v", seen)
	}
}

func TestAppleFirstSignInHasTheUserField(t *testing.T) {
	f := idptest.New(t)
	f.RegisterRedirect(redirect)
	f.SetUser("apple", idptest.User{Subject: "s1", Email: "a@example.com", EmailVerified: true, Name: "Ada Lovelace"})
	p, _ := f.Registry().Provider("apple")
	cfg := f.Config("apple")
	params := idp.AuthParams{ClientID: cfg.ClientID, RedirectURI: redirect, State: "s", Nonce: "n"}
	first, err := f.Authorize(p.AuthURL(params))
	if err != nil {
		t.Fatal(err)
	}
	if first.Method != "POST" || first.URL != redirect {
		t.Fatalf("callback = %+v", first)
	}
	if got := idp.ParseAppleUser(first.Values.Get("user")); got != "Ada Lovelace" {
		t.Fatalf("name = %q", got)
	}
	second, _ := f.Authorize(p.AuthURL(params))
	if second.Values.Get("user") != "" {
		t.Fatal("Apple sends the name only the first time")
	}
}

func TestAppleNeedsFormPost(t *testing.T) {
	f := idptest.New(t)
	if _, err := f.Authorize(f.Endpoints("apple").Authorization + "?client_id=" + f.Config("apple").ClientID +
		"&response_type=code&redirect_uri=x&state=s&nonce=n"); err == nil {
		t.Fatal("the fake accepted an Apple request without form_post")
	}
}
