package resilience

import (
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Many wrong passwords for one account at the same moment: at most the five
// that the limit allows get the answer "invalid_credentials", all others get
// 429 "too_many_attempts" with Retry-After, the right password included, and
// another account is not affected.
func TestConcurrentWrongPasswordsHitTheLimit(t *testing.T) {
	l := newLab(t)
	i := l.instance(l.database)
	i.start()
	_, login := l.user(1)
	_, other := l.user(2)
	c := noRedirect(30 * time.Second)

	var wg sync.WaitGroup
	answers := make([]answer, 60)
	for n := range answers {
		wg.Go(func() { answers[n] = i.signIn(c, login, "wrong "+password, ip(n)) })
	}
	wg.Wait()
	var wrong, limited int
	for _, a := range answers {
		switch {
		case a.status == http.StatusUnauthorized && a.str("error") == "invalid_credentials":
			wrong++
		case a.status == http.StatusTooManyRequests && a.str("error") == "too_many_attempts" && a.headers.Get("Retry-After") != "":
			limited++
		default:
			t.Fatalf("unexpected answer to a wrong password: %v", a)
		}
	}
	if wrong > 5 || limited < len(answers)-5 {
		t.Errorf("%d wrong-password answers and %d limited, the limit is 5 attempts", wrong, limited)
	}
	if a := i.signIn(c, login, password, ip(1000)); a.status != http.StatusTooManyRequests {
		t.Errorf("the right password of a locked account: %v", a)
	}
	if a := i.signIn(c, other, password, ip(1001)); a.status != http.StatusOK {
		t.Errorf("another account: %v", a)
	}
}

// A flood of sign-ins over a slow database, more than the pool of connections
// and the password hashes can serve: every request ends with a documented
// answer within the time limit, the process does not crash, does not keep what
// the flood made, and serves at once when it is over.
func TestSignInFloodOverASlowDatabase(t *testing.T) {
	l := newLab(t)
	pg := l.toxi.proxy(t, "pg", upstream(t, l.database))
	i := l.instance(through(t, l.database, pg))
	i.start()
	const users = 50 // the flood has 5 sign-ins at a time for one account, which is the limit
	logins := make([]string, users)
	for n := range users {
		_, logins[n] = l.user(n)
	}
	c := noRedirect(60 * time.Second)
	if a := i.signIn(c, logins[0], password, ip(0)); a.status != http.StatusOK {
		t.Fatalf("sign-in: %v", a)
	}
	before, _ := i.metric("go_goroutines")

	pg.toxic("latency", map[string]any{"latency": 5})
	var unready atomic.Int64
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if status, _ := i.get("/readyz", 5*time.Second); status != http.StatusOK {
				unready.Add(1)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}()
	const flood = 250
	var wg sync.WaitGroup
	answers := make([]answer, flood)
	for n := range flood {
		wg.Go(func() { answers[n] = i.signIn(c, logins[n%users], password, ip(100+n)) })
	}
	wg.Wait()
	close(stop)

	counts := map[int]int{}
	var slowest time.Duration
	for _, a := range answers {
		if a.err != nil {
			t.Fatalf("no answer to a request of the flood: %v", a)
		}
		counts[a.status]++
		slowest = max(slowest, a.took)
		if !slices.Contains([]int{http.StatusOK, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable}, a.status) {
			t.Fatalf("an answer that is not documented: %v", a)
		}
	}
	if counts[http.StatusOK] == 0 {
		t.Errorf("not one sign-in of the flood worked: %v", counts)
	}
	if slowest > requestLimit {
		t.Errorf("a request of the flood took %s, the limit is %s", slowest, requestLimit)
	}
	pg.heal()
	// The pool and the hash slots are free again.
	for n := range 5 {
		if a := i.signIn(c, logins[n], password, ip(5000+n)); a.status != http.StatusOK || a.took > 2*time.Second {
			t.Fatalf("sign-in after the flood: %v", a)
		}
	}
	after := before
	for range 50 { // the goroutines of finished requests go away
		after, _ = i.metric("go_goroutines")
		if after <= before+20 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if after > before+20 {
		t.Errorf("%.0f goroutines after the flood, %.0f before: the flood left goroutines behind", after, before)
	}
	if !i.running() {
		t.Fatal("the process ended")
	}
	t.Logf("flood of %d: answers %v, slowest %s, /readyz unready %d times, goroutines %.0f before and %.0f after", flood, counts, slowest.Round(time.Millisecond), unready.Load(), before, after)
}

// Every connection of the pool of the requests is busy for much longer than the
// 2 seconds of the readiness check, and the database answers: /readyz says so
// and stays 200. "Ready" means that the database answers, not that a
// connection of the requests is free; otherwise a busy replica leaves rotation
// and its load goes to the others (#241).
func TestReadyzStaysReadyWhenThePoolIsBusy(t *testing.T) {
	l := newLab(t)
	pg := l.toxi.proxy(t, "pg", upstream(t, l.database))
	// A pool of 2 and a slow database make the sign-ins queue for connections.
	i := l.instance(through(t, l.database, pg) + "&pool_max_conns=2")
	i.start()
	const users = 20
	logins := make([]string, users)
	for n := range users {
		_, logins[n] = l.user(n)
	}
	c := noRedirect(60 * time.Second)
	pg.toxic("latency", map[string]any{"latency": 300})

	var wg sync.WaitGroup
	for n := range users {
		wg.Go(func() { _ = i.signIn(c, logins[n], password, ip(n)) })
	}
	// Let the sign-ins take both connections, then watch for longer than the
	// time limit of the check.
	time.Sleep(500 * time.Millisecond)
	var unready, checks int
	for start := time.Now(); time.Since(start) < 8*time.Second; time.Sleep(200 * time.Millisecond) {
		checks++
		if status, _ := i.get("/readyz", 5*time.Second); status != http.StatusOK {
			unready++
		}
	}
	wg.Wait()
	if unready > 0 {
		t.Errorf("/readyz was not 200 in %d of %d checks while the pool of requests was busy and the database answered", unready, checks)
	}
}
