package backchannel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/backchannel"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/token"
)

const publicURL = "https://id.example.com"

var ctx = context.Background()

// receiver is an application that gets logout tokens. statuses are the answers
// of its first requests, then it answers 200.
type receiver struct {
	*httptest.Server
	mu       sync.Mutex
	tokens   []string
	statuses []int
	header   http.Header
	method   string
	hits     int
	delay    time.Duration
	inFlight atomic.Int32
	peak     atomic.Int32
	location string
}

func newReceiver(t *testing.T, statuses ...int) *receiver {
	t.Helper()
	r := &receiver{statuses: statuses}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n := r.inFlight.Add(1)
		defer r.inFlight.Add(-1)
		for {
			p := r.peak.Load()
			if n <= p || r.peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(r.delay)
		_ = req.ParseForm()
		r.mu.Lock()
		r.hits++
		r.tokens = append(r.tokens, req.PostForm.Get("logout_token"))
		r.header, r.method = req.Header.Clone(), req.Method
		status := http.StatusOK
		if len(r.statuses) > 0 {
			status, r.statuses = r.statuses[0], r.statuses[1:]
		}
		location := r.location
		r.mu.Unlock()
		if location != "" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte("body of the application"))
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.tokens)
}

type rig struct {
	t        *testing.T
	pool     *pgxpool.Pool
	keys     *keys.Store
	sessions *session.Service
	sso      *sso.Service
	queue    *backchannel.Queue
	user     directory.User
	classes  *classes
	outcomes *outcomes
	browser  pgtype.UUID // the single sign-on session of the user
}

type classes struct {
	mu sync.Mutex
	l  []egress.Class
}

func (c *classes) add(_ string, class egress.Class) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.l = append(c.l, class)
}

func (c *classes) has(class egress.Class) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Contains(c.l, class)
}

type outcomes struct {
	mu sync.Mutex
	n  map[string]int
}

func (o *outcomes) add(outcome string, n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.n == nil {
		o.n = map[string]int{}
	}
	o.n[outcome] += n
}

func (o *outcomes) get(outcome string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.n[outcome]
}

// newRig starts a database with the tenant acme and a user. policy is the rule
// for outgoing requests: loopback http is allowed unless it is nil.
func newRig(t *testing.T, policy *egress.Policy) *rig {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), discard())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(db.Migrate(ctx, pool))
	must(directory.CreateTenant(ctx, pool, "acme", "Acme"))
	box, err := encrypt.New(bytes.Repeat([]byte{7}, 32))
	must(err)
	r := &rig{t: t, pool: pool, classes: &classes{}, outcomes: &outcomes{}}
	r.keys = keys.NewStore(pool, box)
	issuer := token.NewIssuer(r.keys)
	r.sessions = session.NewService(pool, box, issuer)
	r.sso, err = sso.NewService(pool, publicURL)
	must(err)
	r.user, err = directory.CreateUser(ctx, pool, "acme", directory.NewUser{
		Profile: directory.Profile{Email: "ada@acme.com", Name: "Ada"}, Password: "correct horse battery"})
	must(err)
	r.queue = backchannel.New(backchannel.Options{
		Pool: pool, Issuer: issuer, PublicURL: publicURL, Audit: audit.NewRecorder(pool, discard()), Logger: discard(),
		Observe: r.outcomes.add,
		Client:  egress.NewClient(egress.Options{Purpose: "logout", Policy: policy, Observe: r.classes.add}),
	})
	return r
}

func loopbackPolicy(t *testing.T) *egress.Policy {
	t.Helper()
	p, err := egress.ParsePolicy(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (r *rig) exec(query string, args ...any) {
	r.t.Helper()
	if _, err := r.pool.Exec(ctx, query, args...); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) count(query string, args ...any) int {
	r.t.Helper()
	var n int
	if err := r.pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// client registers a client of the code flow. uri may be empty.
func (r *rig) client(id, uri string, sessionRequired bool) directory.Client {
	r.t.Helper()
	c := directory.Client{
		ID: id, Grants: []string{directory.GrantAuthorizationCode}, RedirectURIs: []string{"https://" + id + ".example.com/cb"},
		BackchannelLogoutURI: uri, BackchannelLogoutSessionRequired: sessionRequired,
	}
	if err := directory.CreateClient(ctx, r.pool, "acme", c); err != nil {
		r.t.Fatal(err)
	}
	return c
}

// signIn opens the single sign-on session of the browser, once.
func (r *rig) signIn() pgtype.UUID {
	r.t.Helper()
	if !r.browser.Valid {
		s, err := r.sso.Establish(ctx, httptest.NewRecorder(), "acme", r.user.ID)
		if err != nil {
			r.t.Fatal(err)
		}
		r.browser = s.ID
	}
	return r.browser
}

// login starts a session of the client in the browser's session and returns its
// id, which is the sid of its ID token.
func (r *rig) login(c directory.Client, scopes ...string) pgtype.UUID {
	r.t.Helper()
	if scopes == nil {
		scopes = []string{"openid"}
	}
	_, sid, err := r.sessions.StartInSSO(ctx, "acme", publicURL+"/t/acme", r.user, c, c.TokenAudience(), r.signIn(), scopes, session.Login{})
	if err != nil {
		r.t.Fatal(err)
	}
	return sid
}

func (r *rig) queued() int { return r.count("SELECT count(*) FROM backchannel_logout_queue") }

// deliver sends what is due, now.
func (r *rig) deliver() {
	r.t.Helper()
	r.exec("UPDATE backchannel_logout_queue SET next_attempt_at = now()")
	if err := r.queue.DeliverDue(ctx); err != nil {
		r.t.Fatal(err)
	}
}

type events []map[string]any

// audited returns the back-channel events, oldest first.
func (r *rig) audited() events {
	r.t.Helper()
	rows, err := r.pool.Query(ctx, `SELECT action, outcome, target_type, target_id, actor_type, details FROM audit_events
		WHERE action LIKE 'session.backchannel_logout_%' ORDER BY id`)
	if err != nil {
		r.t.Fatal(err)
	}
	defer rows.Close()
	var out events
	for rows.Next() {
		var action, outcome, tt, tid, actor string
		var details map[string]any
		if err := rows.Scan(&action, &outcome, &tt, &tid, &actor, &details); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, map[string]any{"action": action, "outcome": outcome, "target_type": tt, "target_id": tid, "actor_type": actor, "details": details})
	}
	return out
}

// verify checks a logout token as a relying party does and returns its claims.
func (r *rig) verify(raw, client string) (map[string]any, jose.Header) {
	r.t.Helper()
	parsed, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		r.t.Fatalf("the token does not parse: %v", err)
	}
	set, err := r.keys.Public(ctx, "acme")
	if err != nil {
		r.t.Fatal(err)
	}
	var claims map[string]any
	var std jwt.Claims
	if err := parsed.Claims(set, &claims, &std); err != nil {
		r.t.Fatalf("the signature does not verify: %v", err)
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: publicURL + "/t/acme", AnyAudience: []string{client}, Time: time.Now()}, time.Second); err != nil {
		r.t.Fatalf("claims: %v", err)
	}
	return claims, parsed.Headers[0]
}

func TestLogoutTokenIsWhatARelyingPartyChecks(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t)
	c := r.client("web", app.URL+"/backchannel", true)
	sid := r.login(c)
	if err := r.sso.End(ctx, "acme", r.browser); err != nil {
		t.Fatal(err)
	}
	if r.queued() != 1 {
		t.Fatalf("%d queued, want 1", r.queued())
	}
	r.deliver()

	raws := app.got()
	if len(raws) != 1 || r.queued() != 0 {
		t.Fatalf("%d requests, %d still queued", len(raws), r.queued())
	}
	if app.method != http.MethodPost || !strings.HasPrefix(app.header.Get("Content-Type"), "application/x-www-form-urlencoded") || app.header.Get("Cache-Control") != "no-store" {
		t.Errorf("request: %s %v", app.method, app.header)
	}
	claims, header := r.verify(raws[0], "web")
	if header.ExtraHeaders["typ"] != "logout+jwt" {
		t.Errorf("typ %v", header.ExtraHeaders["typ"])
	}
	if claims["sub"] != r.user.Subject() || claims["sid"] != directory.UUIDString(sid) {
		t.Errorf("sub and sid: %v", claims)
	}
	if _, ok := claims["nonce"]; ok {
		t.Error("a logout token has no nonce")
	}
	if jti, _ := claims["jti"].(string); jti == "" {
		t.Error("no jti")
	}
	events, _ := claims["events"].(map[string]any)
	if _, ok := events[token.LogoutEvent]; !ok || len(events) != 1 {
		t.Errorf("events %v", claims["events"])
	}
	if claims["iat"] == nil || claims["exp"] == nil || claims["iss"] != publicURL+"/t/acme" || claims["aud"] != "web" {
		t.Errorf("claims %v", claims)
	}
	// The audit event names the session, the client and the user, no token.
	got := r.audited()
	if len(got) != 1 || got[0]["action"] != "session.backchannel_logout_sent" || got[0]["outcome"] != "success" ||
		got[0]["target_id"] != directory.UUIDString(sid) || got[0]["actor_type"] != "anonymous" {
		t.Fatalf("audit %v", got)
	}
	if d := got[0]["details"].(map[string]any); d["client"] != "web" || d["user"] != r.user.Subject() || d["attempts"] != float64(1) {
		t.Errorf("details %v", d)
	}
	if raw, _ := json.Marshal(got); strings.Contains(string(raw), raws[0]) {
		t.Error("the token is in the audit log")
	}
	if r.outcomes.get("sent") != 1 {
		t.Error("not counted as sent")
	}
}

func TestEverySessionEndQueuesALogout(t *testing.T) {
	for name, end := range map[string]func(*rig, pgtype.UUID){
		"end session endpoint": func(r *rig, _ pgtype.UUID) { _ = r.sso.End(ctx, "acme", r.browser) },
		"a new sign-in replaces it": func(r *rig, _ pgtype.UUID) {
			next, err := r.sso.Establish(ctx, httptest.NewRecorder(), "acme", r.user.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := r.sso.Replace(ctx, "acme", r.browser, next.ID); err != nil {
				t.Fatal(err)
			}
		},
		"an administrator ends one sign-in": func(r *rig, _ pgtype.UUID) {
			if _, err := directory.EndUserSession(ctx, r.pool, "acme", r.user.ID, r.browser); err != nil {
				t.Fatal(err)
			}
		},
		"an administrator ends one client session": func(r *rig, sid pgtype.UUID) {
			if _, err := directory.EndUserSession(ctx, r.pool, "acme", r.user.ID, sid); err != nil {
				t.Fatal(err)
			}
		},
		"all sessions of the user": func(r *rig, _ pgtype.UUID) {
			if err := directory.EndUserSessions(ctx, r.pool, "acme", r.user.ID); err != nil {
				t.Fatal(err)
			}
		},
		"password change": func(r *rig, _ pgtype.UUID) {
			if err := directory.SetPassword(ctx, r.pool, "acme", r.user.ID, "another long password"); err != nil {
				t.Fatal(err)
			}
		},
		"user suspended": func(r *rig, _ pgtype.UUID) {
			if err := directory.SetState(ctx, r.pool, "acme", r.user.ID, "suspended"); err != nil {
				t.Fatal(err)
			}
		},
		"user deleted": func(r *rig, _ pgtype.UUID) {
			if err := directory.SetState(ctx, r.pool, "acme", r.user.ID, "deleted"); err != nil {
				t.Fatal(err)
			}
		},
		"the session is revoked (a refresh token used twice)": func(r *rig, sid pgtype.UUID) {
			if err := r.sessions.Revoke(ctx, "acme", sid); err != nil {
				t.Fatal(err)
			}
		},
		"the maintenance sweep (idle expiry)": func(r *rig, _ pgtype.UUID) {
			r.exec("UPDATE sso_sessions SET last_used_at = now() - interval '2 days'")
			if err := sso.Purge(ctx, r.pool); err != nil {
				t.Fatal(err)
			}
		},
		"the maintenance sweep (longest lifetime)": func(r *rig, _ pgtype.UUID) {
			r.exec("UPDATE sso_sessions SET created_at = now() - interval '3 days', last_used_at = now()")
			if err := sso.Purge(ctx, r.pool); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, loopbackPolicy(t))
			app := newReceiver(t)
			sid := r.login(r.client("web", app.URL+"/logout", false))
			if r.queued() != 0 {
				t.Fatal("queued before anything ended")
			}
			end(r, sid)
			if r.queued() != 1 {
				t.Fatalf("%d queued, want 1", r.queued())
			}
			r.deliver()
			raws := app.got()
			if len(raws) != 1 {
				t.Fatalf("%d requests, want 1", len(raws))
			}
			claims, _ := r.verify(raws[0], "web")
			if claims["sid"] != directory.UUIDString(sid) || claims["sub"] != r.user.Subject() {
				t.Errorf("claims %v", claims)
			}
			// Ending again queues nothing: the session ended once.
			r.exec("UPDATE sessions SET ended_at = now()")
			if r.queued() != 0 {
				t.Error("a session that had ended queued again")
			}
		})
	}
}

func TestOneTokenPerClientAndNothingForOthers(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	a, b, plain := newReceiver(t), newReceiver(t), newReceiver(t)
	ca := r.client("alpha", a.URL+"/x", false)
	cb := r.client("beta", b.URL+"/x", false)
	cNone := r.client("gamma", "", false)
	cNoID := r.client("delta", plain.URL+"/x", false)
	sa, sb := r.login(ca), r.login(cb)
	r.login(cNone)
	// A session that never had an ID token has no sid that the application knows.
	r.login(cNoID, "profile")
	// A session of another user, in another browser, does not end.
	other, err := directory.CreateUser(ctx, r.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "bob@acme.com"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	otherSSO, err := r.sso.Establish(ctx, httptest.NewRecorder(), "acme", other.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.sessions.StartInSSO(ctx, "acme", publicURL+"/t/acme", other, ca, ca.TokenAudience(), otherSSO.ID, []string{"openid"}, session.Login{}); err != nil {
		t.Fatal(err)
	}

	if err := r.sso.End(ctx, "acme", r.browser); err != nil {
		t.Fatal(err)
	}
	r.deliver()
	if len(a.got()) != 1 || len(b.got()) != 1 || len(plain.got()) != 0 {
		t.Fatalf("alpha %d beta %d no ID token %d, want 1 1 0", len(a.got()), len(b.got()), len(plain.got()))
	}
	for _, c := range []struct {
		app    *receiver
		client string
		sid    pgtype.UUID
	}{{a, "alpha", sa}, {b, "beta", sb}} {
		claims, _ := r.verify(c.app.got()[0], c.client)
		if claims["sid"] != directory.UUIDString(c.sid) || claims["aud"] != c.client {
			t.Errorf("%s: %v", c.client, claims)
		}
	}
	if r.queued() != 0 {
		t.Errorf("%d left", r.queued())
	}
}

func TestSessionOfOfflineAccessThatStaysOpenSendsNothing(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t)
	c := r.client("web", app.URL+"/x", false)
	c.Grants = append(c.Grants, directory.GrantRefreshToken)
	c.Scopes = []string{"openid", "offline_access"}
	if err := directory.UpdateClient(ctx, r.pool, "acme", c); err != nil {
		t.Fatal(err)
	}
	r.login(c, "openid", "offline_access")
	// The browser session runs out; a session with offline_access stays open.
	r.exec("UPDATE sso_sessions SET last_used_at = now() - interval '2 days'")
	if err := sso.Purge(ctx, r.pool); err != nil {
		t.Fatal(err)
	}
	r.deliver()
	if len(app.got()) != 0 {
		t.Error("a session that is still open was logged out")
	}
}

func TestRetryAfterAServerErrorWithAFreshToken(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t, 500, 503, 429, 408)
	r.login(r.client("web", app.URL+"/x", false))
	if err := r.sso.End(ctx, "acme", r.browser); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		r.deliver()
		if r.queued() != 1 {
			t.Fatal("a status that may pass left the queue")
		}
	}
	r.deliver()
	raws := app.got()
	if len(raws) != 5 || r.queued() != 0 {
		t.Fatalf("%d requests, %d queued", len(raws), r.queued())
	}
	seen := map[string]bool{}
	for _, raw := range raws {
		claims, _ := r.verify(raw, "web")
		jti := claims["jti"].(string)
		if seen[jti] {
			t.Error("two attempts have the same jti")
		}
		seen[jti] = true
	}
	if r.outcomes.get("retried") != 4 || r.outcomes.get("sent") != 1 || r.outcomes.get("failed") != 0 {
		t.Errorf("retried %d sent %d failed %d", r.outcomes.get("retried"), r.outcomes.get("sent"), r.outcomes.get("failed"))
	}
	if got := r.audited(); len(got) != 1 || got[0]["action"] != "session.backchannel_logout_sent" || got[0]["details"].(map[string]any)["attempts"] != float64(5) {
		t.Errorf("audit %v", got)
	}
}

func TestNoRetryAfterAClientError(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 410, 422} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			r := newRig(t, loopbackPolicy(t))
			app := newReceiver(t, status, 200)
			sid := r.login(r.client("web", app.URL+"/x", false))
			_ = r.sso.End(ctx, "acme", r.browser)
			r.deliver()
			r.deliver()
			if len(app.got()) != 1 || r.queued() != 0 {
				t.Fatalf("%d requests, %d queued: a final answer was retried", len(app.got()), r.queued())
			}
			got := r.audited()
			if len(got) != 1 || got[0]["action"] != "session.backchannel_logout_failed" || got[0]["outcome"] != "failure" || got[0]["target_id"] != directory.UUIDString(sid) {
				t.Fatalf("audit %v", got)
			}
			d := got[0]["details"].(map[string]any)
			if d["reason"] != "rejected" || d["status"] != nil || strings.Contains(toJSON(got), "body of the application") {
				t.Errorf("details %v", d)
			}
			if r.outcomes.get("failed") != 1 || r.outcomes.get("retried") != 0 {
				t.Error("metrics")
			}
		})
	}
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestGivesUpAfterTheLastAttempt(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t, 500, 500, 500, 500, 500, 500, 500, 500)
	r.login(r.client("web", app.URL+"/x", false))
	_ = r.sso.End(ctx, "acme", r.browser)
	for range 10 {
		r.deliver()
	}
	// One attempt, and one more after each of the five waits.
	if len(app.got()) != 6 || r.queued() != 0 {
		t.Fatalf("%d requests, %d queued, want 6 and 0", len(app.got()), r.queued())
	}
	got := r.audited()
	if len(got) != 1 || got[0]["action"] != "session.backchannel_logout_failed" || got[0]["details"].(map[string]any)["reason"] != "unavailable" || got[0]["details"].(map[string]any)["attempts"] != float64(6) {
		t.Errorf("audit %v", got)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	target := newReceiver(t)
	app := newReceiver(t, 302, 302)
	app.location = target.URL + "/elsewhere"
	r.login(r.client("web", app.URL+"/x", false))
	_ = r.sso.End(ctx, "acme", r.browser)
	r.deliver()
	if len(target.got()) != 0 {
		t.Fatal("the redirect was followed")
	}
	if len(app.got()) != 1 || r.queued() != 0 {
		t.Fatalf("%d requests, %d queued", len(app.got()), r.queued())
	}
	if got := r.audited(); len(got) != 1 || got[0]["details"].(map[string]any)["reason"] != "bad_response" {
		t.Errorf("audit %v", got)
	}
}

func TestPrivateAddressIsNotCalled(t *testing.T) {
	// No exception: the receiver is on a loopback address.
	r := newRig(t, nil)
	app := newReceiver(t)
	c := r.client("web", app.URL+"/x", false)
	r.login(c)
	_ = r.sso.End(ctx, "acme", r.browser)
	r.deliver()
	if len(app.got()) != 0 {
		t.Fatal("a loopback address was called")
	}
	got := r.audited()
	if len(got) != 1 || got[0]["details"].(map[string]any)["reason"] != "blocked_scheme" {
		t.Errorf("audit %v", got)
	}
	if r.queued() != 0 {
		t.Error("a blocked address stays in the queue")
	}
	// An address in a private range, over https, is blocked at the dialer.
	r2 := newRig(t, nil)
	r2.login(r2.client("web", "https://10.1.2.3/x", false))
	_ = r2.sso.End(ctx, "acme", r2.browser)
	r2.deliver()
	if !r2.classes.has(egress.BlockedAddress) {
		t.Error("the private address was not refused by the dialer")
	}
	if got := r2.audited(); len(got) != 1 || got[0]["details"].(map[string]any)["reason"] != "blocked_address" {
		t.Errorf("audit %v", got)
	}
}

func TestNetworkErrorIsRetried(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t)
	r.login(r.client("web", app.URL+"/x", false))
	app.Close() // nothing listens
	_ = r.sso.End(ctx, "acme", r.browser)
	r.deliver()
	if r.queued() != 1 || r.outcomes.get("retried") != 1 {
		t.Fatalf("%d queued, %d retried", r.queued(), r.outcomes.get("retried"))
	}
}

func TestClientWithoutAddressAnymoreDropsTheEntry(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t)
	c := r.client("web", app.URL+"/x", false)
	r.login(c)
	_ = r.sso.End(ctx, "acme", r.browser)
	c.BackchannelLogoutURI = ""
	if err := directory.UpdateClient(ctx, r.pool, "acme", c); err != nil {
		t.Fatal(err)
	}
	r.deliver()
	if len(app.got()) != 0 || r.queued() != 0 || r.outcomes.get("dropped") != 1 {
		t.Errorf("%d requests, %d queued, %d dropped", len(app.got()), r.queued(), r.outcomes.get("dropped"))
	}
	// A client that is deleted takes its entries along.
	c2 := r.client("gone", app.URL+"/x", false)
	r.exec("DELETE FROM sso_sessions")
	r.browser = pgtype.UUID{}
	r.login(c2)
	_ = r.sso.End(ctx, "acme", r.browser)
	if err := directory.DeleteClient(ctx, r.pool, "acme", "gone"); err != nil {
		t.Fatal(err)
	}
	if r.queued() != 0 {
		t.Error("an entry outlived its client")
	}
}

func TestEntryOutlivesTheUser(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t)
	r.login(r.client("web", app.URL+"/x", false))
	_ = r.sso.End(ctx, "acme", r.browser)
	// The rows of the user and the sessions go, as a purge or a removal would do.
	r.exec("DELETE FROM sessions")
	r.exec("DELETE FROM sso_sessions")
	r.exec("DELETE FROM users")
	if r.queued() != 1 {
		t.Fatal("the entry went with the user")
	}
	r.deliver()
	if len(app.got()) != 1 {
		t.Fatal("not delivered")
	}
}

func TestPurgeExpiresAndCaps(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t)
	r.login(r.client("web", app.URL+"/x", false))
	_ = r.sso.End(ctx, "acme", r.browser)
	// Past the window of 10 minutes: never claimed again.
	r.exec("UPDATE backchannel_logout_queue SET expires_at = now() - interval '1 second', next_attempt_at = now()")
	if err := r.queue.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	if len(app.got()) != 0 {
		t.Fatal("an expired entry was sent")
	}
	if err := r.queue.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if r.queued() != 0 || r.outcomes.get("expired") != 1 {
		t.Fatalf("%d queued, %d expired", r.queued(), r.outcomes.get("expired"))
	}
	if got := r.audited(); len(got) != 1 || got[0]["details"].(map[string]any)["reason"] != "expired" || got[0]["outcome"] != "failure" {
		t.Errorf("audit %v", got)
	}

	// More than the cap of a tenant: the oldest go.
	r.exec(`INSERT INTO backchannel_logout_queue (tenant_id, client_id, user_id, session_id, created_at)
		SELECT 'acme', 'web', $1, gen_random_uuid(), now() - make_interval(secs => g) FROM generate_series(1, $2) g`, r.user.ID, backchannel.MaxQueued+3)
	if err := r.queue.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if n := r.queued(); n != backchannel.MaxQueued {
		t.Fatalf("%d queued, want %d", n, backchannel.MaxQueued)
	}
	if r.outcomes.get("dropped") != 3 {
		t.Errorf("dropped %d", r.outcomes.get("dropped"))
	}
	if r.count("SELECT count(*) FROM backchannel_logout_queue WHERE created_at < now() - make_interval(secs => $1)", float64(backchannel.MaxQueued)+30) != 0 {
		t.Error("a newer entry was dropped instead of the oldest")
	}
	depth, err := r.queue.Depth(ctx)
	if err != nil || depth != backchannel.MaxQueued {
		t.Errorf("depth %d %v", depth, err)
	}
}

func TestAtMostTwoRequestsToOneHostAtOnce(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t)
	app.delay = 150 * time.Millisecond
	c := r.client("web", app.URL+"/x", false)
	for range 6 {
		r.login(c)
	}
	_ = r.sso.End(ctx, "acme", r.browser)
	r.exec("UPDATE backchannel_logout_queue SET next_attempt_at = now()")
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := r.queue.DeliverDue(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(app.got()) != 6 || r.queued() != 0 {
		t.Fatalf("%d requests, %d queued", len(app.got()), r.queued())
	}
	if peak := app.peak.Load(); peak != 2 {
		t.Errorf("peak of %d requests at once, want 2", peak)
	}
	// One token per session, though one client: the sids differ.
	sids := map[any]bool{}
	for _, raw := range app.got() {
		claims, _ := r.verify(raw, "web")
		sids[claims["sid"]] = true
	}
	if len(sids) != 6 {
		t.Errorf("%d different sid, want 6", len(sids))
	}
}

func TestRunDeliversAndStops(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t)
	r.login(r.client("web", app.URL+"/x", false))
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { r.queue.Run(runCtx); close(done) }()
	_ = r.sso.End(ctx, "acme", r.browser)
	deadline := time.Now().Add(10 * time.Second)
	for len(app.got()) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	stop()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run does not stop")
	}
	if len(app.got()) != 1 {
		t.Errorf("%d requests", len(app.got()))
	}
}

func TestOnlyHttpsOrLoopbackAddressesAreSaved(t *testing.T) {
	r := newRig(t, nil)
	for _, uri := range []string{"http://app.example.com/x", "ftp://app.example.com/x", "https://user:pw@app.example.com/x", "https://app.example.com/x#f", "https://app.example.com/*"} {
		c := directory.Client{ID: "web", Grants: []string{directory.GrantAuthorizationCode}, BackchannelLogoutURI: uri}
		if err := directory.CreateClient(ctx, r.pool, "acme", c); err == nil {
			t.Errorf("%q was saved", uri)
		}
	}
	// The flag without an address.
	c := directory.Client{ID: "web", Grants: []string{directory.GrantAuthorizationCode}, BackchannelLogoutSessionRequired: true}
	if err := directory.CreateClient(ctx, r.pool, "acme", c); err == nil {
		t.Error("session_required without an address was saved")
	}
	// The address needs the code flow, and the system realm has none.
	c = directory.Client{ID: "web", Grants: []string{directory.GrantDirectSignIn}, BackchannelLogoutURI: "https://app.example.com/x"}
	if err := directory.CreateClient(ctx, r.pool, "acme", c); err == nil {
		t.Error("an address without the authorization_code grant was saved")
	}
	c = directory.Client{ID: "web", Grants: []string{directory.GrantAuthorizationCode}, BackchannelLogoutURI: "https://app.example.com/x"}
	if err := directory.CreateClient(ctx, r.pool, directory.SystemTenant, c); err == nil {
		t.Error("an address was saved in the system realm")
	}
	if err := directory.CreateClient(ctx, r.pool, "acme", c); err != nil {
		t.Fatal(err)
	}
	got, err := directory.GetClient(ctx, r.pool, "acme", "web")
	if err != nil || got.BackchannelLogoutURI != c.BackchannelLogoutURI || got.BackchannelLogoutSessionRequired {
		t.Errorf("%+v %v", got, err)
	}
}

func TestTokenIsSignedAgainForEveryAttemptAndKeepsNoSecret(t *testing.T) {
	r := newRig(t, loopbackPolicy(t))
	app := newReceiver(t, 500, 500)
	r.login(r.client("web", app.URL+"/x", false))
	_ = r.sso.End(ctx, "acme", r.browser)
	r.deliver()
	r.deliver()
	raws := app.got()
	if len(raws) != 2 || raws[0] == raws[1] {
		t.Fatalf("%d requests; the second token is the first", len(raws))
	}
	// The queue holds ids and the host only: no token and no address.
	var text string
	if err := r.pool.QueryRow(ctx, "SELECT to_jsonb(q)::text FROM backchannel_logout_queue q LIMIT 1").Scan(&text); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text, "eyJ") || strings.Contains(text, "http") || !strings.Contains(text, `"host": "127.0.0.1"`) {
		t.Errorf("the queue holds %s", text)
	}
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }
