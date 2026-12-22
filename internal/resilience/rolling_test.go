package resilience

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// balanced sends a request to the instances in turn, and to the next one when
// an instance does not answer, as a load balancer with a health check does.
type balanced struct {
	instances []*instance
	next      atomic.Int64
}

func (b *balanced) do(request func(*instance) answer) answer {
	var last answer
	start := int(b.next.Add(1))
	for k := range 4 * len(b.instances) { // the instance that is up may be the other one for a moment
		last = request(b.instances[(start+k)%len(b.instances)])
		if last.err == nil && last.status < 500 {
			return last
		}
		time.Sleep(25 * time.Millisecond)
	}
	return last
}

// Two instances on one database are restarted one after the other, as a
// rolling update does, while clients refresh their tokens: no session ends, no
// refresh token is taken for a stolen one, both instances sign and verify with
// the same keys, and no instance crashes or needs to be killed.
func TestRollingRestartOfTwoInstances(t *testing.T) {
	l := newLab(t)
	a := l.instance(l.database)
	a.start() // migrates
	b := l.instance(l.database)
	b.start()
	lb := &balanced{instances: []*instance{a, b}}
	const users = 8
	logins := make([]string, users)
	for n := range users {
		_, logins[n] = l.user(n)
	}
	c := noRedirect(10 * time.Second)

	// The first tokens of a tenant come at the same moment from both: they
	// still make one key.
	var wg sync.WaitGroup
	first := make([]answer, users)
	for n := range users {
		wg.Go(func() { first[n] = []*instance{a, b}[n%2].signIn(c, logins[n], password, ip(n)) })
	}
	wg.Wait()
	chains := make([]string, users)
	access := make([]string, users)
	for n, f := range first {
		if f.status != http.StatusOK {
			t.Fatalf("first sign-in: %v", f)
		}
		chains[n], access[n] = f.str("refresh_token"), f.str("access_token")
	}
	if n := l.count(`SELECT count(*) FROM signing_keys WHERE tenant_id = 'acme' AND retired_at IS NULL`); n != 1 {
		t.Fatalf("%d active signing keys after the first sign-ins on two instances, want 1", n)
	}
	sameKeys := func(when string) {
		t.Helper()
		ja, jb := a.jwks(c), b.jwks(c)
		if ja.status != http.StatusOK || jb.status != http.StatusOK || !reflect.DeepEqual(ja.body, jb.body) {
			t.Fatalf("the instances publish different keys %s:\n%v\n%v", when, ja, jb)
		}
	}
	sameKeys("at the start")

	var mu sync.Mutex
	var refreshes atomic.Int64
	stop := make(chan struct{})
	for n := range users {
		wg.Go(func() {
			c := noRedirect(10 * time.Second)
			for {
				select {
				case <-stop:
					return
				default:
				}
				token := chains[n]
				r := lb.do(func(i *instance) answer { return i.refresh(c, "backend", token) })
				if r.status != http.StatusOK {
					t.Errorf("refresh during the rolling restart: %v", r)
					return
				}
				// A request that a load balancer sends again, to the other
				// instance, gets the same new token and does not end the session.
				if refreshes.Load()%3 == 0 {
					again := lb.do(func(i *instance) answer { return i.refresh(c, "backend", token) })
					if again.status != http.StatusOK || again.str("refresh_token") != r.str("refresh_token") {
						t.Errorf("the same refresh token sent again got %v, want the same new token as before", again)
						return
					}
				}
				mu.Lock()
				chains[n] = r.str("refresh_token")
				mu.Unlock()
				refreshes.Add(1)
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
	for range 2 { // two full rounds
		for _, i := range []*instance{a, b} {
			time.Sleep(500 * time.Millisecond)
			i.terminate()
			if i.exit != nil {
				t.Errorf("an instance stopped with %v after SIGTERM, want a clean exit\n%s", i.exit, i.logs())
			}
			time.Sleep(300 * time.Millisecond) // the other one serves alone
			i.startProcess()
			i.waitReady(30 * time.Second)
		}
	}
	time.Sleep(500 * time.Millisecond)
	close(stop)
	wg.Wait()

	if refreshes.Load() < 100 {
		t.Fatalf("only %d refreshes: the test has no load", refreshes.Load())
	}
	sameKeys("after the restarts")
	if n := l.count(`SELECT count(*) FROM signing_keys WHERE tenant_id = 'acme'`); n != 1 {
		t.Errorf("%d signing keys after the restarts, want the one of the start", n)
	}
	if n := l.count(`SELECT count(*) FROM sessions WHERE ended_at IS NOT NULL`); n != 0 {
		t.Errorf("%d sessions ended", n)
	}
	if n := l.count(`SELECT count(*) FROM audit_events WHERE action = 'session.reuse_detect'`); n != 0 {
		t.Errorf("%d reuse detections: a token that a restarted instance saw was taken for a stolen one", n)
	}
	// The key of what was issued before the restarts is still published by both.
	for n := range users {
		for _, i := range []*instance{a, b} {
			if !publishes(i.jwks(c), kidOf(t, access[n])) {
				t.Fatalf("an instance does not publish the key of a token from before the restarts")
			}
		}
		if r := []*instance{a, b}[n%2].refresh(c, "backend", chains[n]); r.status != http.StatusOK {
			t.Fatalf("the refresh token at the end of the restarts does not work: %v", r)
		}
	}
	t.Logf("%d refreshes during two rolling restarts", refreshes.Load())
}

// kidOf returns the key id in the header of a JWT.
func kidOf(t *testing.T, jwt string) string {
	t.Helper()
	head, _, _ := strings.Cut(jwt, ".")
	raw, err := base64.RawURLEncoding.DecodeString(head)
	var h struct{ Kid string }
	if err != nil || json.Unmarshal(raw, &h) != nil || h.Kid == "" {
		t.Fatalf("not a token with a key id: %q", jwt)
	}
	return h.Kid
}

// publishes says whether the key set has the key.
func publishes(jwks answer, kid string) bool {
	keys, _ := jwks.body["keys"].([]any)
	for _, k := range keys {
		if m, _ := k.(map[string]any); m["kid"] == kid {
			return true
		}
	}
	return false
}
