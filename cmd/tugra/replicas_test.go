package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/sso"
)

// Two whole instances on one database, as two replicas behind a load balancer.
// What is promised to happen once, or to be seen everywhere, has to come from
// the database: each case runs for many rounds with requests to both instances
// at the same moment, so that a read followed by a write fails.
const (
	rounds         = 50
	replicaIssuer  = "https://id.example.com"
	replicaCB      = "https://app.example.com/cb"
	replicaCheck   = "a-verifier-of-at-least-43-characters-0123456789"
	replicaTenant  = "/t/acme"
	replicaSignOut = "https://app.example.com/signed-out"
)

type replicas struct {
	a, b   string // base URLs
	secret map[string]string
	user   directory.User
	sso    *sso.Service
	audits func(action string) int
	pool   *pgxpool.Pool
}

type answerOf struct {
	status   int
	header   http.Header
	body     map[string]any
	location *url.URL
}

var noRedirect = &http.Client{
	Timeout:       20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func newReplicas(t *testing.T) *replicas {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	database := dbtest.New(t)
	r := &replicas{secret: map[string]string{}}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	start := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		must(err)
		address := l.Addr().String()
		must(l.Close())
		env := map[string]string{
			"TUGRA_DATABASE_URL": database, "TUGRA_PUBLIC_URL": replicaIssuer, "TUGRA_LISTEN_ADDR": address,
			"TUGRA_ENCRYPTION_KEY": base64.StdEncoding.EncodeToString(make([]byte, 32)),
			// So that each round can come from another address and has its own
			// rate limit.
			"TUGRA_TRUSTED_PROXIES": "127.0.0.1/32",
		}
		done := make(chan error, 1)
		go func() { done <- runWith(ctx, env) }()
		t.Cleanup(func() {
			cancel()
			if err := <-done; err != nil {
				t.Errorf("run: %v", err)
			}
		})
		base := "http://" + address
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			if res, err := noRedirect.Get(base + "/readyz"); err == nil {
				_ = res.Body.Close()
				if res.StatusCode == http.StatusOK {
					return base
				}
			}
			if time.Now().After(deadline) {
				t.Fatal("the instance did not become ready")
			}
		}
	}
	t.Cleanup(cancel)
	// One after the other: the first one migrates the database.
	r.a, r.b = start(), start()

	pool, err := db.Open(context.Background(), database, discard)
	must(err)
	t.Cleanup(pool.Close)
	r.pool = pool
	background := context.Background()
	must(directory.CreateTenant(background, pool, "acme", "Acme"))
	r.user, err = directory.CreateUser(background, pool, "acme", directory.NewUser{
		Profile: directory.Profile{Email: "ada@acme.com"}, Password: "correct horse battery",
	})
	must(err)
	code := []string{directory.GrantAuthorizationCode, directory.GrantRefreshToken}
	scopes := []string{"openid", "offline_access"}
	for _, c := range []directory.Client{
		{ID: "web", Grants: code, RedirectURIs: []string{replicaCB}, PostLogoutRedirectURIs: []string{replicaSignOut}, Scopes: scopes},
		{ID: "custom", Grants: code, RedirectURIs: []string{replicaCB}, Scopes: scopes, LoginURL: "https://login.example.com/start", LoginClient: "web"},
		{ID: "backend", Grants: []string{directory.GrantDirectSignIn}},
	} {
		must(directory.CreateClient(background, pool, "acme", c))
		r.secret[c.ID] = directory.NewSecret()
		_, err := directory.AddClientSecret(background, pool, "acme", c.ID, r.secret[c.ID])
		must(err)
	}
	r.sso, err = sso.NewService(pool, replicaIssuer)
	must(err)
	r.audits = func(action string) int {
		t.Helper()
		var n int
		must(pool.QueryRow(background, "SELECT count(*) FROM audit_events WHERE tenant_id = 'acme' AND action = $1", action).Scan(&n))
		return n
	}
	return r
}

// cookie signs the user in: a single sign-on session, as the sign-in page does.
func (r *replicas) cookie(t *testing.T) *http.Cookie {
	t.Helper()
	w := httptest.NewRecorder()
	if _, err := r.sso.Establish(context.Background(), w, "acme", r.user.ID); err != nil {
		t.Fatal(err)
	}
	return w.Result().Cookies()[0]
}

// call sends one request. It reports a failure instead of stopping the test, so
// that it may run in any goroutine.
func call(t *testing.T, method, target, body string, header map[string]string, cookies ...*http.Cookie) answerOf {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Error(err)
		return answerOf{}
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	res, err := noRedirect.Do(req)
	if err != nil {
		t.Error(err)
		return answerOf{}
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Error(err)
	}
	out := answerOf{status: res.StatusCode, header: res.Header}
	_ = json.Unmarshal(raw, &out.body)
	out.location, _ = res.Location()
	return out
}

// together runs n requests that start at the same moment, every other one at
// the second instance.
func (r *replicas) together(n int, do func(base string) answerOf) []answerOf {
	start := make(chan struct{})
	out := make([]answerOf, n)
	done := make(chan struct{})
	for i := range n {
		base := r.a
		if i%2 == 1 {
			base = r.b
		}
		go func() {
			<-start
			out[i] = do(base)
			done <- struct{}{}
		}()
	}
	close(start)
	for range n {
		<-done
	}
	return out
}

func (r *replicas) authorize(t *testing.T, base, client string, cookie *http.Cookie, extra ...string) answerOf {
	t.Helper()
	return r.authorizeFrom(t, base, "10.0.0.1", client, cookie, extra...)
}

// authorizeFrom is authorize for a browser at the address source.
func (r *replicas) authorizeFrom(t *testing.T, base, source, client string, cookie *http.Cookie, extra ...string) answerOf {
	t.Helper()
	sum := sha256.Sum256([]byte(replicaCheck))
	q := url.Values{
		"client_id": {client}, "redirect_uri": {replicaCB}, "response_type": {"code"}, "scope": {"openid offline_access"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
	}
	for i := 0; i < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}
	var cookies []*http.Cookie
	if cookie != nil {
		cookies = append(cookies, cookie)
	}
	return call(t, http.MethodGet, base+replicaTenant+"/authorize?"+q.Encode(), "", map[string]string{"X-Forwarded-For": source}, cookies...)
}

func (r *replicas) code(t *testing.T, cookie *http.Cookie) string {
	t.Helper()
	res := r.authorize(t, r.a, "web", cookie)
	if res.location == nil || res.location.Query().Get("code") == "" {
		t.Fatalf("no code: %d %v", res.status, res.header)
	}
	return res.location.Query().Get("code")
}

func (r *replicas) token(t *testing.T, base, source string, form url.Values) answerOf {
	t.Helper()
	return call(t, http.MethodPost, base+replicaTenant+"/oauth/token", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": source,
		"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("web:"+r.secret["web"])),
	})
}

func redeem(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {replicaCB}, "code_verifier": {replicaCheck}}
}

func refresh(token string) url.Values {
	return url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}}
}

func text(res answerOf, field string) string {
	s, _ := res.body[field].(string)
	return s
}

func statuses(all []answerOf) []int {
	out := make([]int, len(all))
	for i, a := range all {
		out[i] = a.status
	}
	slices.Sort(out)
	return out
}

func TestTwoReplicas(t *testing.T) {
	r := newReplicas(t)

	t.Run("an authorization code works once", func(t *testing.T) {
		cookie := r.cookie(t)
		for round := range rounds {
			source := fmt.Sprintf("10.1.%d.1", round)
			code := r.code(t, cookie)
			before := r.audits("authorization.code_reuse_detect")
			got := r.together(2, func(base string) answerOf { return r.token(t, base, source, redeem(code)) })
			// At most one gets tokens: none, if the other one came before the
			// first had recorded its session.
			winner, loser := got[0], got[1]
			if winner.status != http.StatusOK {
				winner, loser = loser, winner
			}
			if text(loser, "error") != "invalid_grant" || (winner.status != http.StatusOK && text(winner, "error") != "invalid_grant") {
				t.Fatalf("round %d: %d %v and %d %v", round, winner.status, winner.body, loser.status, loser.body)
			}
			if n := r.audits("authorization.code_reuse_detect"); n != before+1 {
				t.Fatalf("round %d: the reuse was not detected (%d events, %d before)", round, n, before)
			}
			// Once the first use has finished, one more attempt ends its session.
			if again := r.token(t, r.b, source, redeem(code)); text(again, "error") != "invalid_grant" {
				t.Fatalf("round %d: %d %v", round, again.status, again.body)
			}
			if winner.status != http.StatusOK {
				continue
			}
			if after := r.token(t, r.a, source, refresh(text(winner, "refresh_token"))); text(after, "error") != "invalid_grant" {
				t.Fatalf("round %d: the session of a reused code is open: %d %v", round, after.status, after.body)
			}
		}
	})

	// The reuse arrives after the first redemption used the code up and before it
	// linked its session. A lock on the user's row holds the first one there.
	t.Run("a code reused during its first redemption leaves no session", func(t *testing.T) {
		ctx := context.Background()
		code, source := r.code(t, r.cookie(t)), "10.6.0.1"
		open := func() (n int) {
			t.Helper()
			if err := r.pool.QueryRow(ctx, "SELECT count(*) FROM sessions WHERE tenant_id = 'acme' AND ended_at IS NULL").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := open()
		lock, err := r.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback(ctx) }()
		if _, err := lock.Exec(ctx, "SELECT 1 FROM users WHERE tenant_id = 'acme' AND id = $1 FOR UPDATE", r.user.ID); err != nil {
			t.Fatal(err)
		}
		first := make(chan answerOf, 1)
		go func() { first <- r.token(t, r.a, source, redeem(code)) }()
		hash := sha256.Sum256([]byte(code))
		for used, deadline := false, time.Now().Add(10*time.Second); !used; time.Sleep(5 * time.Millisecond) {
			if err := r.pool.QueryRow(ctx, "SELECT consumed_at IS NOT NULL FROM authorization_codes WHERE tenant_id = 'acme' AND hash = $1", hash[:]).Scan(&used); err != nil || time.Now().After(deadline) {
				t.Fatalf("the code was not used: %v", err)
			}
		}
		if second := r.token(t, r.b, source, redeem(code)); text(second, "error") != "invalid_grant" {
			t.Fatalf("the reuse: %d %v", second.status, second.body)
		}
		if err := lock.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if res := <-first; text(res, "error") != "invalid_grant" {
			t.Errorf("the first redemption of a reused code got %d", res.status)
		}
		if n := open(); n != before {
			t.Errorf("%d sessions are open, want %d", n, before)
		}
	})

	t.Run("a refresh token used at once gets one successor", func(t *testing.T) {
		cookie := r.cookie(t)
		for round := range rounds {
			source := fmt.Sprintf("10.2.%d.1", round)
			first := r.token(t, r.a, source, redeem(r.code(t, cookie)))
			old := text(first, "refresh_token")
			if old == "" {
				t.Fatalf("round %d: %d %v", round, first.status, first.body)
			}
			got := r.together(4, func(base string) answerOf { return r.token(t, base, source, refresh(old)) })
			successor := text(got[0], "refresh_token")
			for _, res := range got {
				if res.status != http.StatusOK || successor == "" || successor == old || text(res, "refresh_token") != successor {
					t.Fatalf("round %d: %d %v, the first successor is %q", round, res.status, res.body, successor)
				}
			}
			if next := r.token(t, r.b, source, refresh(successor)); next.status != http.StatusOK {
				t.Fatalf("round %d: the successor does not work: %d %v", round, next.status, next.body)
			}
		}
	})

	t.Run("a one-time token works once", func(t *testing.T) {
		for round := range rounds {
			source := fmt.Sprintf("10.3.%d.1", round)
			started := r.authorizeFrom(t, r.a, source, "custom", nil)
			if started.location == nil || started.location.Query().Get("login_challenge") == "" {
				t.Fatalf("round %d: no challenge: %d %v", round, started.status, started.header)
			}
			challenge := started.location.Query().Get("login_challenge")
			binding := (&http.Response{Header: started.header}).Cookies()[0]
			body := fmt.Sprintf(`{"subject":%q,"auth_time":%d}`, directory.UUIDString(r.user.ID), time.Now().Unix())
			accepted := r.together(2, func(base string) answerOf {
				return call(t, http.MethodPost, base+replicaTenant+"/login-challenges/"+challenge+"/accept", body, map[string]string{
					"Content-Type": "application/json", "X-Forwarded-For": source,
					"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("web:"+r.secret["web"])),
				})
			})
			if s := statuses(accepted); !slices.Equal(s, []int{200, 404}) {
				t.Fatalf("round %d: the challenge was accepted with %v", round, s)
			}
			winner := accepted[0]
			if winner.status != http.StatusOK {
				winner = accepted[1]
			}
			back, err := url.Parse(text(winner, "redirect_to"))
			if err != nil {
				t.Fatal(err)
			}
			completed := r.together(2, func(base string) answerOf {
				return call(t, http.MethodGet, base+back.RequestURI(), "", nil, binding)
			})
			if s := statuses(completed); !slices.Equal(s, []int{302, 400}) {
				t.Fatalf("round %d: the verifier was used with %v", round, s)
			}
		}
	})

	t.Run("the rate limit counts the attempts of both", func(t *testing.T) {
		const attempts, allowed = 12, 5 // ratelimit.SignIn allows 5 per account
		for round := range rounds {
			body := fmt.Sprintf(`{"login":"nobody-%d@acme.com","password":"wrong password","ip":"10.4.%d.1"}`, round, round)
			got := r.together(attempts, func(base string) answerOf {
				return call(t, http.MethodPost, base+replicaTenant+"/sign-in", body, map[string]string{
					"Content-Type":  "application/json",
					"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("backend:"+r.secret["backend"])),
				})
			})
			counted := map[int]int{}
			for _, res := range got {
				counted[res.status]++
			}
			if counted[http.StatusUnauthorized] != allowed || counted[http.StatusTooManyRequests] != attempts-allowed {
				t.Fatalf("round %d: statuses %v, want %d checked and the rest refused", round, counted, allowed)
			}
		}
	})

	t.Run("a sign-out at one instance ends the sign-in at the other", func(t *testing.T) {
		for round := range rounds {
			source := fmt.Sprintf("10.5.%d.1", round)
			cookie := r.cookie(t)
			tokens := r.token(t, r.a, source, redeem(r.code(t, cookie)))
			if tokens.status != http.StatusOK {
				t.Fatalf("round %d: %d %v", round, tokens.status, tokens.body)
			}
			// The other instance knows the sign-in before it ends.
			if res := r.authorize(t, r.b, "web", cookie, "prompt", "none"); res.location == nil || res.location.Query().Get("code") == "" {
				t.Fatalf("round %d: no single sign-on: %d %v", round, res.status, res.header)
			}
			out := url.Values{"id_token_hint": {text(tokens, "id_token")}, "post_logout_redirect_uri": {replicaSignOut}}
			if res := call(t, http.MethodGet, r.a+replicaTenant+"/logout?"+out.Encode(), "", nil, cookie); res.location == nil || res.location.String() != replicaSignOut {
				t.Fatalf("round %d: sign-out: %d %v", round, res.status, res.header)
			}
			if res := r.authorize(t, r.b, "web", cookie, "prompt", "none"); res.location == nil || res.location.Query().Get("error") != "login_required" {
				t.Fatalf("round %d: the ended sign-in still works: %d %v", round, res.status, res.header)
			}
			if res := r.token(t, r.b, source, refresh(text(tokens, "refresh_token"))); text(res, "error") != "invalid_grant" {
				t.Fatalf("round %d: refresh after the sign-out: %d %v", round, res.status, res.body)
			}
			info := call(t, http.MethodGet, r.b+replicaTenant+"/userinfo", "", map[string]string{"Authorization": "Bearer " + text(tokens, "access_token")})
			if info.status != http.StatusUnauthorized {
				t.Fatalf("round %d: UserInfo after the sign-out: %d", round, info.status)
			}
		}
	})
}
