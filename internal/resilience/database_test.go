package resilience

import (
	"net/http"
	"sync"
	"testing"
	"time"
)

// hammer runs work in workers goroutines until d has passed and returns every
// answer. work gets the number of the worker and of the call.
func hammer(workers int, d time.Duration, work func(worker, call int) answer) []answer {
	var (
		mu  sync.Mutex
		all []answer
		wg  sync.WaitGroup
	)
	end := time.Now().Add(d)
	for w := range workers {
		wg.Go(func() {
			for call := 0; time.Now().Before(end); call++ {
				a := work(w, call)
				mu.Lock()
				all = append(all, a)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return all
}

// untilReady waits for /readyz and returns how long it took.
func untilReady(t *testing.T, i *instance, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < limit {
		if status, _ := i.get("/readyz", time.Second); status == http.StatusOK {
			return time.Since(start)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("/readyz is not ready %s after the database came back (the process was not restarted)\n%s", limit, i.logs())
	return 0
}

// What a client sees while PostgreSQL is gone: a clean 5xx at once, never a
// hang, never a wrong 4xx that says the credentials are bad, never a crash;
// /readyz says so; and when the database is back the same process serves again.
func TestPostgreSQLStopsAndReturns(t *testing.T) {
	l := newLab(t)
	pg := l.toxi.proxy(t, "pg", upstream(t, l.database))
	i := l.instance(through(t, l.database, pg))
	i.start()
	_, login := l.user(1)
	c := noRedirect(15 * time.Second)
	first := i.signIn(c, login, password, ip(0))
	if first.status != http.StatusOK {
		t.Fatalf("sign-in before the outage: %v", first)
	}
	pid := i.pid()
	access := first.str("access_token")

	pg.down()
	var ready []int
	var rmu sync.Mutex
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			status, _ := i.get("/readyz", 5*time.Second)
			rmu.Lock()
			ready = append(ready, status)
			rmu.Unlock()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	answers := hammer(8, 10*time.Second, func(w, n int) answer {
		switch n % 3 {
		case 0:
			return i.signIn(c, login, password, ip(1+w*1000+n))
		case 1:
			return i.clientCredentials(c)
		default:
			return i.userinfo(c, access)
		}
	})
	close(stop)
	var slowest time.Duration
	for _, a := range answers {
		slowest = max(slowest, a.took)
		switch {
		case a.err != nil:
			t.Fatalf("a request got no answer while the database was down (a hang or a dropped connection): %v", a)
		case a.status != http.StatusInternalServerError && a.status != http.StatusServiceUnavailable && a.status != http.StatusOK:
			// 200 is possible for what needs no database, such as a token that
			// is checked with the keys in memory.
			t.Fatalf("wrong status while the database was down: %v", a)
		case a.status == http.StatusOK && a.str("access_token") != "":
			t.Fatalf("a sign-in or token succeeded without a database: %v", a)
		}
		if a.took > 5*time.Second {
			t.Errorf("a request took %s with the database down: %v", a.took, a)
		}
	}
	if len(answers) < 20 {
		t.Errorf("only %d requests in 10 s: the clients were blocked", len(answers))
	}
	rmu.Lock()
	unready := 0
	for _, s := range ready {
		if s == http.StatusServiceUnavailable {
			unready++
		}
	}
	rmu.Unlock()
	if unready == 0 || unready < len(ready)-2 {
		t.Errorf("/readyz did not say unready while the database was down: %v", ready)
	}

	pg.up()
	back := untilReady(t, i, 30*time.Second)
	again := i.signIn(c, login, password, ip(2))
	if again.status != http.StatusOK {
		t.Fatalf("sign-in after the database came back: %v", again)
	}
	if !i.running() || i.pid() != pid {
		t.Fatal("the process was restarted")
	}
	t.Logf("%d requests during 10 s of outage, the slowest took %s; ready again %s after the database", len(answers), slowest.Round(time.Millisecond), back.Round(time.Millisecond))
}

// A database that stops answering, without closing the connection (a firewall
// that drops packets, a failover in progress), must not hold requests for ever
// or leave the pool of connections stuck for good.
func TestPostgreSQLStallsAndReturns(t *testing.T) {
	l := newLab(t)
	pg := l.toxi.proxy(t, "pg", upstream(t, l.database))
	i := l.instance(through(t, l.database, pg))
	i.start()
	_, login := l.user(1)
	c := noRedirect(60 * time.Second)
	if first := i.signIn(c, login, password, ip(0)); first.status != http.StatusOK {
		t.Fatalf("sign-in before the stall: %v", first)
	}

	pg.toxic("timeout", map[string]any{"timeout": 0}) // data is dropped, connections stay open
	var mu sync.Mutex
	var slowest time.Duration
	answers := hammer(6, 25*time.Second, func(w, n int) answer {
		a := i.signIn(c, login, password, ip(10+w*1000+n))
		mu.Lock()
		slowest = max(slowest, a.took)
		mu.Unlock()
		return a
	})
	for _, a := range answers {
		if a.err != nil || (a.status != http.StatusInternalServerError && a.status != http.StatusServiceUnavailable) {
			t.Fatalf("a request that waited for a stalled database must end in 500 or 503: %v", a)
		}
	}
	if slowest > requestLimit {
		t.Errorf("a request waited %s for a database that does not answer; the limit is %s", slowest.Round(time.Millisecond), requestLimit)
	}
	if status, _ := i.get("/readyz", 10*time.Second); status != http.StatusServiceUnavailable {
		t.Errorf("/readyz while the database stalls: %d", status)
	}

	pg.heal()
	untilReady(t, i, 60*time.Second)
	// The pool must give working connections again, not ones that wait for ever.
	for n := range 5 {
		if a := i.signIn(c, login, password, ip(20+n)); a.status != http.StatusOK || a.took > 5*time.Second {
			t.Fatalf("sign-in after the stall: %v", a)
		}
	}
	if !i.running() {
		t.Fatal("the process ended")
	}
}

// requestLimit is the longest a request may wait for the database.
const requestLimit = 28 * time.Second
