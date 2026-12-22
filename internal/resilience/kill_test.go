package resilience

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/sso"
)

// killAfter ends the instance with SIGKILL after d and starts it again at once,
// as a node that dies and a supervisor that restarts the container.
func killAfter(i *instance, d time.Duration) {
	time.Sleep(d)
	i.kill()
	i.startProcess()
	i.waitReady(30 * time.Second)
}

// A process that is killed while it signs users in leaves no session without a
// refresh token, no sign-in event without a session, and every token that a
// client received works afterwards, once.
func TestKillDuringSignIn(t *testing.T) {
	l := newLab(t)
	i := l.instance(l.database)
	i.start()
	const users = 12
	logins := make([]string, users)
	for n := range users {
		_, logins[n] = l.user(n)
	}

	var mu sync.Mutex
	var received []string // refresh tokens that clients got
	var succeeded, unknown atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range users {
		wg.Go(func() {
			c := noRedirect(5 * time.Second)
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				a := i.signIn(c, logins[w], password, ip(w*100000+n))
				switch {
				case a.err != nil:
					unknown.Add(1) // the answer was lost: the sign-in may or may not have happened
					time.Sleep(20 * time.Millisecond)
				case a.status == http.StatusOK:
					succeeded.Add(1)
					mu.Lock()
					received = append(received, a.str("refresh_token"))
					mu.Unlock()
				case a.status >= 500:
					time.Sleep(20 * time.Millisecond)
				default:
					t.Errorf("sign-in answered %v", a)
				}
			}
		})
	}
	for range 3 {
		killAfter(i, 1500*time.Millisecond)
	}
	time.Sleep(time.Second)
	close(stop)
	wg.Wait()

	if len(received) < 50 {
		t.Fatalf("only %d sign-ins worked: the test has no load", len(received))
	}
	// Half-written state.
	if n := l.count(`SELECT count(*) FROM sessions s WHERE NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.tenant_id = s.tenant_id AND r.session_id = s.id)`); n != 0 {
		t.Errorf("%d sessions have no refresh token", n)
	}
	sessions := l.count(`SELECT count(*) FROM sessions`)
	events := l.count(`SELECT count(*) FROM audit_events WHERE action = 'user.sign_in' AND outcome = 'success'`)
	// An event is written after its session and before its answer.
	if events < int(succeeded.Load()) || events > sessions {
		t.Errorf("%d sign-in events for %d sessions and %d answers: an event must follow its session and precede its answer, and not repeat", events, sessions, succeeded.Load())
	}
	// Every token that a client received works, exactly once as a first use.
	c := noRedirect(10 * time.Second)
	for _, token := range received {
		first := i.refresh(c, "backend", token)
		if first.status != http.StatusOK {
			t.Fatalf("a refresh token that was handed out does not work after the kills: %v", first)
		}
	}
	t.Logf("%d sessions, %d answers received, %d lost to the kills, %d events", sessions, succeeded.Load(), unknown.Load(), events)
}

// A client whose refresh request is cut off by a kill sends the same token
// again. The token has been used up or not; either way the client gets one new
// token, the same one every time, the session survives, and the session never
// holds two tokens that work.
func TestKillDuringRefresh(t *testing.T) {
	l := newLab(t)
	i := l.instance(l.database)
	i.start()
	const users = 10
	start := make([]string, users)
	{
		c := noRedirect(10 * time.Second)
		for n := range users {
			_, login := l.user(n)
			a := i.signIn(c, login, password, ip(n))
			if a.status != http.StatusOK {
				t.Fatalf("sign-in: %v", a)
			}
			start[n] = a.str("refresh_token")
		}
	}

	var mu sync.Mutex
	successor := map[string]map[string]bool{} // token -> every token it was answered with
	current := make([]string, users)
	copy(current, start)
	var rounds atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range users {
		wg.Go(func() {
			c := noRedirect(5 * time.Second)
			for {
				select {
				case <-stop:
					return
				default:
				}
				token := current[w]
				a := i.refresh(c, "backend", token)
				switch {
				case a.err != nil || a.status >= 500:
					time.Sleep(20 * time.Millisecond) // sends the same token again
				case a.status == http.StatusOK:
					mu.Lock()
					if successor[token] == nil {
						successor[token] = map[string]bool{}
					}
					successor[token][a.str("refresh_token")] = true
					mu.Unlock()
					current[w] = a.str("refresh_token")
					rounds.Add(1)
				default:
					// The session was ended, or the token was not known: the
					// client would have to sign in again.
					t.Errorf("refresh answered %v", a)
					return
				}
			}
		})
	}
	for range 4 {
		killAfter(i, 1500*time.Millisecond)
	}
	time.Sleep(time.Second)
	close(stop)
	wg.Wait()

	for token, next := range successor {
		if len(next) != 1 {
			t.Errorf("one refresh token was answered with %d different new tokens", len(next))
			_ = token
		}
	}
	if rounds.Load() < 100 {
		t.Fatalf("only %d refreshes: the test has no load", rounds.Load())
	}
	if n := l.count(`SELECT count(*) FROM sessions WHERE ended_at IS NOT NULL`); n != 0 {
		t.Errorf("%d sessions ended: the reuse detection fired on a retry", n)
	}
	if n := l.count(`SELECT count(*) FROM audit_events WHERE action = 'session.reuse_detect'`); n != 0 {
		t.Errorf("%d reuse events", n)
	}
	// One token that works per session: the unused ones.
	if n := l.count(`SELECT count(*) FROM (SELECT session_id FROM refresh_tokens WHERE used_at IS NULL GROUP BY session_id HAVING count(*) <> 1) x`); n != 0 {
		t.Errorf("%d sessions do not hold exactly one unused refresh token", n)
	}
	if n := l.count(`SELECT count(*) FROM sessions s WHERE NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.session_id = s.id AND r.used_at IS NULL)`); n != 0 {
		t.Errorf("%d sessions hold no refresh token that works", n)
	}
	// The token of each client at the end still works.
	c := noRedirect(10 * time.Second)
	for w, token := range current {
		if a := i.refresh(c, "backend", token); a.status != http.StatusOK {
			t.Errorf("the last token of client %d does not work: %v", w, a)
		}
	}
	t.Logf("%d refreshes over 4 kills", rounds.Load())
}

// A code that was handed out works once. When the process is killed in the
// middle of the exchange, the client either has its tokens, or the code is
// spent or still good, but never gives tokens twice, whether the client tries
// again or somebody replays the code.
func TestKillDuringCodeExchange(t *testing.T) {
	l := newLab(t)
	i := l.instance(l.database)
	i.start()
	user, _ := l.user(1)
	service, err := sso.NewService(l.pool, issuer)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if _, err := service.Establish(context.Background(), w, tenant, user.ID); err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	const rounds, perRound = 6, 100
	c := noRedirect(10 * time.Second)
	issue := func(round int) []string {
		values := make([]string, perRound)
		for n := range perRound {
			q := url.Values{
				"client_id": {"web"}, "redirect_uri": {callback}, "response_type": {"code"}, "scope": {"openid offline_access"},
				"code_challenge": {challenge}, "code_challenge_method": {"S256"},
			}
			req, _ := http.NewRequest(http.MethodGet, i.base+"/t/"+tenant+"/authorize?"+q.Encode(), nil)
			req.AddCookie(cookie)
			req.Header.Set("X-Forwarded-For", ip(round*perRound+n))
			res, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			loc, _ := res.Location()
			if loc == nil || loc.Query().Get("code") == "" {
				t.Fatalf("no code: %d", res.StatusCode)
			}
			values[n] = loc.Query().Get("code")
		}
		return values
	}
	exchange := func(code string, source int) answer {
		return i.tokenFrom(c, "web", url.Values{
			"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "code_verifier": {verifier},
		}, ip(100000+source))
	}
	total := 0
	for round := range rounds {
		values := issue(round)
		wins := make([]int, perRound)
		var wg sync.WaitGroup
		killed := make(chan struct{})
		go func() {
			defer close(killed)
			// Anywhere from before the first request to after the last one.
			time.Sleep(time.Duration(2+round*round*3) * time.Millisecond)
			i.kill()
			i.startProcess()
			i.waitReady(30 * time.Second)
		}()
		var mu sync.Mutex
		for n := range perRound {
			wg.Go(func() {
				if a := exchange(values[n], round*perRound*3+n); a.status == http.StatusOK {
					mu.Lock()
					wins[n]++
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		<-killed
		// The client tries again, and somebody replays the code.
		for again := 1; again <= 2; again++ {
			for n := range perRound {
				if a := exchange(values[n], round*perRound*3+again*perRound+n); a.status == http.StatusOK {
					wins[n]++
				}
			}
		}
		for n, w := range wins {
			total += w
			if w > 1 {
				t.Errorf("round %d: code %d gave tokens %d times", round, n, w)
			}
		}
	}
	// What is written: one client session per exchange that got as far as the
	// session, at most one per code, and one unused refresh token for each.
	sessions := l.count(`SELECT count(*) FROM sessions WHERE client_id = 'web'`)
	consumed := l.count(`SELECT count(*) FROM authorization_codes WHERE consumed_at IS NOT NULL`)
	if sessions > consumed || sessions < total {
		t.Errorf("%d sessions for %d consumed codes and %d answers with tokens", sessions, consumed, total)
	}
	if n := l.count(`SELECT count(*) FROM sessions s WHERE NOT EXISTS (SELECT 1 FROM refresh_tokens r WHERE r.session_id = s.id AND r.used_at IS NULL)`); n != 0 {
		t.Errorf("%d sessions hold no refresh token", n)
	}
	t.Logf("%d codes, %d gave tokens, %d consumed, %d sessions, %d consumed without a session (lost to a kill)", rounds*perRound, total, consumed, sessions, consumed-sessions)
}
