package session_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/token"
)

const issuerURL = "https://id.example.com/t/acme"

var ctx = context.Background()

type fixture struct {
	pool    *pgxpool.Pool
	service *session.Service
	user    directory.User
	backend directory.Client // may refresh
	other   directory.Client // may refresh
	plain   directory.Client // may not refresh
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.DiscardHandler))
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
	client := func(id string, grants ...string) directory.Client {
		c := directory.Client{ID: id, Grants: grants}
		must(directory.CreateClient(ctx, pool, "acme", c))
		return c
	}
	f := fixture{
		pool:    pool,
		backend: client("backend", directory.GrantDirectSignIn, directory.GrantRefreshToken),
		other:   client("other", directory.GrantDirectSignIn, directory.GrantRefreshToken),
		plain:   client("plain", directory.GrantDirectSignIn),
	}
	f.user, err = directory.CreateUser(ctx, pool, "acme", directory.NewUser{
		Profile: directory.Profile{Email: "ada@acme.com", Name: "Ada"}, Password: "correct horse battery"})
	must(err)
	box, err := encrypt.New(bytes.Repeat([]byte{7}, 32))
	must(err)
	f.service = session.NewService(pool, box, token.NewIssuer(keys.NewStore(pool, box)))
	return f
}

func (f fixture) start(t *testing.T, client directory.Client) session.Tokens {
	t.Helper()
	// As a sign-in that begins now: an earlier case may have ended sessions.
	user, err := directory.GetUser(ctx, f.pool, "acme", f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := f.service.Start(ctx, "acme", issuerURL, user, client, client.TokenAudience())
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

func (f fixture) refresh(client directory.Client, refresh string) (session.Tokens, error) {
	return f.service.Refresh(ctx, "acme", issuerURL, client, refresh)
}

func (f fixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f fixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) openSessions(t *testing.T) int {
	return f.count(t, "SELECT count(*) FROM sessions WHERE ended_at IS NULL")
}

func claims(t *testing.T, access string) map[string]any {
	t.Helper()
	parsed, err := jwt.ParseSigned(access, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := parsed.UnsafeClaimsWithoutVerification(&c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestStartIssuesRefreshTokenOnlyForClientsThatMayRefresh(t *testing.T) {
	f := newFixture(t)
	if first := f.start(t, f.backend); first.Refresh == "" || first.Access == "" {
		t.Errorf("%+v", first)
	}
	if plain := f.start(t, f.plain); plain.Refresh != "" || plain.Access == "" {
		t.Errorf("%+v", plain)
	}
	if n := f.count(t, "SELECT count(*) FROM refresh_tokens"); n != 1 {
		t.Errorf("%d refresh tokens stored, want 1", n)
	}
}

func TestRefreshRotates(t *testing.T) {
	f := newFixture(t)
	first := f.start(t, f.backend)
	if err := directory.CreatePermission(ctx, f.pool, "acme", "invoice:read"); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "accountant", Permissions: []string{"invoice:read"}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(ctx, f.pool, "acme", f.user.ID, "accountant"); err != nil {
		t.Fatal(err)
	}
	if _, err := directory.UpdateUser(ctx, f.pool, "acme", f.user.ID, directory.Profile{Email: "ada@acme.com", Name: "Ada Lovelace"}); err != nil {
		t.Fatal(err)
	}

	second, err := f.refresh(f.backend, first.Refresh)
	if err != nil {
		t.Fatal(err)
	}
	if second.Refresh == "" || second.Refresh == first.Refresh {
		t.Fatal("the refresh token was not replaced")
	}
	before, after := claims(t, first.Access), claims(t, second.Access)
	if before["sid"] != after["sid"] || before["jti"] == after["jti"] || after["sub"] != f.user.Subject() {
		t.Errorf("before %v after %v", before, after)
	}
	// Roles and the profile are read again.
	if perms, _ := after["permissions"].([]any); len(perms) != 1 || after["name"] != "Ada Lovelace" {
		t.Errorf("claims %v", after)
	}
	third, err := f.refresh(f.backend, second.Refresh)
	if err != nil || third.Refresh == second.Refresh {
		t.Fatalf("%+v %v", third, err)
	}
}

func TestRefreshTokensAreStoredHashed(t *testing.T) {
	f := newFixture(t)
	first := f.start(t, f.backend)
	second, err := f.refresh(f.backend, first.Refresh)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := f.pool.Query(ctx, "SELECT hash, coalesce(successor_sealed, ''::bytea) FROM refresh_tokens")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var hash, sealed []byte
		if err := rows.Scan(&hash, &sealed); err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{first.Refresh, second.Refresh} {
			if bytes.Contains(hash, []byte(secret)) || bytes.Contains(sealed, []byte(secret)) {
				t.Fatal("a refresh token is readable in the database")
			}
		}
		n++
	}
	if n != 2 {
		t.Errorf("%d rows, want 2", n)
	}
}

func TestRepeatInGraceReturnsTheSameSuccessor(t *testing.T) {
	f := newFixture(t)
	first := f.start(t, f.backend)
	successors := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			next, err := f.refresh(f.backend, first.Refresh)
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			successors[next.Refresh] = true
			mu.Unlock()
		})
	}
	wg.Wait()
	if len(successors) != 1 {
		t.Fatalf("%d different successors, want 1", len(successors))
	}
	if n := f.count(t, "SELECT count(*) FROM refresh_tokens"); n != 2 {
		t.Errorf("%d refresh tokens stored, want the first and its successor", n)
	}
	if f.openSessions(t) != 1 {
		t.Error("the session ended")
	}
}

func TestReuseAfterGraceEndsTheSession(t *testing.T) {
	f := newFixture(t)
	first := f.start(t, f.backend)
	second, err := f.refresh(f.backend, first.Refresh)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE refresh_tokens SET used_at = now() - interval '11 seconds' WHERE used_at IS NOT NULL")
	if _, err := f.refresh(f.backend, first.Refresh); !errors.Is(err, session.ErrInvalidGrant) {
		t.Fatalf("err = %v", err)
	}
	if f.openSessions(t) != 0 {
		t.Error("the session is still open")
	}
	if _, err := f.refresh(f.backend, second.Refresh); !errors.Is(err, session.ErrInvalidGrant) {
		t.Errorf("the successor still works: %v", err)
	}
}

func TestSuccessorIsForgottenAfterGrace(t *testing.T) {
	f := newFixture(t)
	first := f.start(t, f.backend)
	if _, err := f.refresh(f.backend, first.Refresh); err != nil {
		t.Fatal(err)
	}
	sealed := "SELECT count(*) FROM refresh_tokens WHERE successor_sealed IS NOT NULL"
	if err := session.Purge(ctx, f.pool); err != nil || f.count(t, sealed) != 1 {
		t.Fatalf("a successor was forgotten inside the grace period: %v", err)
	}
	f.exec(t, "UPDATE refresh_tokens SET used_at = now() - interval '11 seconds' WHERE used_at IS NOT NULL")
	if err := session.Purge(ctx, f.pool); err != nil || f.count(t, sealed) != 0 {
		t.Fatalf("a successor was kept after the grace period: %v", err)
	}
}

func TestRefreshIsRefused(t *testing.T) {
	f := newFixture(t)
	setup := func() string { return f.start(t, f.backend).Refresh }

	for name, c := range map[string]struct {
		client  directory.Client
		token   func() string
		prepare func(t *testing.T)
	}{
		"unknown token":  {f.backend, func() string { return "nope" }, nil},
		"empty token":    {f.backend, func() string { return "" }, nil},
		"another client": {f.other, setup, nil},
		"ended session":  {f.backend, setup, func(t *testing.T) { f.exec(t, "UPDATE sessions SET ended_at = now()") }},
		"suspended user": {f.backend, setup, func(t *testing.T) {
			if err := directory.SetState(ctx, f.pool, "acme", f.user.ID, "suspended"); err != nil {
				t.Fatal(err)
			}
		}},
		"idle too long":   {f.backend, setup, func(t *testing.T) { f.exec(t, "UPDATE refresh_tokens SET created_at = now() - interval '15 days'") }},
		"session too old": {f.backend, setup, func(t *testing.T) { f.exec(t, "UPDATE sessions SET created_at = now() - interval '91 days'") }},
	} {
		t.Run(name, func(t *testing.T) {
			f.exec(t, "DELETE FROM sessions")
			f.exec(t, "UPDATE users SET state = 'active'")
			presented := c.token()
			if c.prepare != nil {
				c.prepare(t)
			}
			if _, err := f.refresh(c.client, presented); !errors.Is(err, session.ErrInvalidGrant) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	f.exec(t, "UPDATE users SET state = 'active'")
	if _, err := f.refresh(f.backend, setup()); err != nil {
		t.Errorf("refusals stop a valid token: %v", err)
	}
}

func withRefresh(idle, maximum time.Duration) directory.Settings {
	s := directory.DefaultSettings
	s.RefreshIdle, s.RefreshMax = idle, maximum
	return s
}

func withSSO(idle, maximum time.Duration) directory.Settings {
	s := directory.DefaultSettings
	s.SSOIdle, s.SSOMax = idle, maximum
	return s
}

func TestLifetimesAreTenantSettings(t *testing.T) {
	f := newFixture(t)
	settings, err := directory.GetSettings(ctx, f.pool, "acme")
	if err != nil || settings.RefreshIdle != 14*24*time.Hour || !reflect.DeepEqual(settings, directory.DefaultSettings) || settings.SSOIdle != 8*time.Hour || settings.SSOMax != 24*time.Hour {
		t.Fatalf("%+v %v", settings, err)
	}
	if err := directory.UpdateSettings(ctx, f.pool, "acme", withRefresh(time.Hour, 2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	first := f.start(t, f.backend)
	f.exec(t, "UPDATE refresh_tokens SET created_at = now() - interval '61 minutes'")
	if _, err := f.refresh(f.backend, first.Refresh); !errors.Is(err, session.ErrInvalidGrant) {
		t.Errorf("idle: %v", err)
	}
	second := f.start(t, f.backend)
	f.exec(t, "UPDATE sessions SET created_at = now() - interval '121 minutes' WHERE ended_at IS NULL")
	if _, err := f.refresh(f.backend, second.Refresh); !errors.Is(err, session.ErrInvalidGrant) {
		t.Errorf("maximum: %v", err)
	}
	for name, s := range map[string]directory.Settings{
		"idle below a minute":      withRefresh(time.Second, time.Hour),
		"maximum below idle":       withRefresh(2*time.Hour, time.Hour),
		"maximum above a year":     withRefresh(time.Hour, 366*24*time.Hour),
		"fractions":                withRefresh(time.Hour+time.Millisecond, 2*time.Hour),
		"sso idle below a minute":  withSSO(time.Second, time.Hour),
		"sso maximum below idle":   withSSO(2*time.Hour, time.Hour),
		"sso maximum above a year": withSSO(time.Hour, 366*24*time.Hour),
		"sso fractions":            withSSO(time.Hour+time.Millisecond, 2*time.Hour),
		"sso zero":                 withSSO(0, 0),
	} {
		if err := directory.UpdateSettings(ctx, f.pool, "acme", s); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := directory.UpdateSettings(ctx, f.pool, "nobody", withRefresh(time.Hour, time.Hour)); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
	if err := directory.UpdateSettings(ctx, f.pool, "acme", withSSO(3*time.Hour, 6*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, err := directory.GetSettings(ctx, f.pool, "acme"); err != nil || got.SSOIdle != 3*time.Hour || got.SSOMax != 6*time.Hour {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := directory.GetSettings(ctx, f.pool, "nobody"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("unknown tenant: %v", err)
	}
}

func TestEnd(t *testing.T) {
	f := newFixture(t)
	first := f.start(t, f.backend)
	var sid string
	if err := f.pool.QueryRow(ctx, "SELECT id::text FROM sessions").Scan(&sid); err != nil {
		t.Fatal(err)
	}
	if err := f.service.End(ctx, "acme", f.other, sid); err != nil || f.openSessions(t) != 1 {
		t.Fatalf("another client ended the session: %v", err)
	}
	if err := f.service.End(ctx, "acme", f.backend, "not-a-uuid"); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("malformed id: %v", err)
	}
	for range 2 { // ending twice is fine
		if err := f.service.End(ctx, "acme", f.backend, sid); err != nil {
			t.Fatal(err)
		}
	}
	if f.openSessions(t) != 0 {
		t.Error("the session is still open")
	}
	if _, err := f.refresh(f.backend, first.Refresh); !errors.Is(err, session.ErrInvalidGrant) {
		t.Errorf("refresh after sign-out: %v", err)
	}
}

func TestPurgeDeletesOldRefreshTokens(t *testing.T) {
	f := newFixture(t)
	f.start(t, f.backend)
	f.start(t, f.backend)
	f.exec(t, "UPDATE refresh_tokens SET created_at = now() - interval '15 days' WHERE hash = (SELECT hash FROM refresh_tokens LIMIT 1)")
	if err := session.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, "SELECT count(*) FROM refresh_tokens"); n != 1 {
		t.Errorf("%d refresh tokens left, want 1", n)
	}
	if f.openSessions(t) != 2 {
		t.Error("purging ended a session")
	}
}

func TestPurgeDeletesOldSessions(t *testing.T) {
	f := newFixture(t)
	// The default lifetime of a session is 90 days. Every session gets a refresh
	// token, which goes with it.
	ids := map[string]string{}
	for _, name := range []string{"ended long ago", "ended recently", "open", "expired long ago", "expired recently"} {
		f.start(t, f.backend)
		var id string
		if err := f.pool.QueryRow(ctx, "SELECT id::text FROM sessions WHERE NOT (id::text = ANY($1)) LIMIT 1", idList(ids)).Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	f.exec(t, "UPDATE sessions SET ended_at = now() - interval '31 days' WHERE id = $1", ids["ended long ago"])
	f.exec(t, "UPDATE sessions SET ended_at = now() - interval '29 days' WHERE id = $1", ids["ended recently"])
	f.exec(t, "UPDATE sessions SET created_at = now() - interval '121 days' WHERE id = $1", ids["expired long ago"])
	f.exec(t, "UPDATE sessions SET created_at = now() - interval '100 days' WHERE id = $1", ids["expired recently"])
	if err := session.Purge(ctx, f.pool); err != nil {
		t.Fatal(err)
	}
	for name, id := range ids {
		want := 1
		if name == "ended long ago" || name == "expired long ago" {
			want = 0
		}
		if n := f.count(t, "SELECT count(*) FROM sessions WHERE id = $1", id); n != want {
			t.Errorf("session %q: %d rows, want %d", name, n, want)
		}
		if n := f.count(t, "SELECT count(*) FROM refresh_tokens WHERE session_id = $1", id); n > want {
			t.Errorf("session %q: %d refresh tokens left", name, n)
		}
	}
}

func idList(ids map[string]string) []string {
	out := []string{}
	for _, id := range ids {
		out = append(out, id)
	}
	return out
}

func TestTokenMetadataClaimsAreATenantSetting(t *testing.T) {
	f := newFixture(t)
	settings, err := directory.GetSettings(ctx, f.pool, "acme")
	if err != nil || len(settings.TokenMetadataClaims) != 0 {
		t.Fatalf("default: %+v %v", settings, err)
	}
	settings.TokenMetadataClaims = []string{"department", "cost_center"}
	if err := directory.UpdateSettings(ctx, f.pool, "acme", settings); err != nil {
		t.Fatal(err)
	}
	if got, err := directory.GetSettings(ctx, f.pool, "acme"); err != nil || !reflect.DeepEqual(got.TokenMetadataClaims, settings.TokenMetadataClaims) {
		t.Errorf("%+v %v", got, err)
	}
	long := strings.Repeat("k", 129)
	many := make([]string, 51)
	for i := range many {
		many[i] = "k" + strconv.Itoa(i)
	}
	for name, keys := range map[string][]string{
		"empty key": {""}, "twice": {"a", "a"}, "too long": {long}, "too many": many, "control character": {"a\nb"}, "invalid UTF-8": {"a\xffb"},
	} {
		s := directory.DefaultSettings
		s.TokenMetadataClaims = keys
		if err := directory.UpdateSettings(ctx, f.pool, "acme", s); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAccessTokenCarriesOnlyTheListedMetadata(t *testing.T) {
	f := newFixture(t)
	f.exec(t, `UPDATE users SET metadata = '{"department": "finance", "salary": 100, "team": {"id": 7}}'`)
	if got, ok := claims(t, f.start(t, f.backend).Access)["metadata"]; ok {
		t.Errorf("a tenant that lists no keys gets %v", got)
	}
	s := directory.DefaultSettings
	s.TokenMetadataClaims = []string{"department", "team", "missing"}
	if err := directory.UpdateSettings(ctx, f.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	first := f.start(t, f.backend)
	want := map[string]any{"department": "finance", "team": map[string]any{"id": float64(7)}}
	if got := claims(t, first.Access)["metadata"]; !reflect.DeepEqual(got, want) {
		t.Errorf("metadata %v, want %v", got, want)
	}
	// A refresh reads the setting and the metadata again.
	f.exec(t, `UPDATE users SET metadata = '{"department": "sales", "salary": 1}'`)
	refreshed, err := f.refresh(f.backend, first.Refresh)
	if err != nil {
		t.Fatal(err)
	}
	if got := claims(t, refreshed.Access)["metadata"]; !reflect.DeepEqual(got, map[string]any{"department": "sales"}) {
		t.Errorf("after refresh %v", got)
	}
	// Nothing to select: the claim is left out.
	f.exec(t, `UPDATE users SET metadata = '{"salary": 1}'`)
	if got, ok := claims(t, f.start(t, f.backend).Access)["metadata"]; ok {
		t.Errorf("no listed key is set, got %v", got)
	}
}

func TestRolesOnlyLeavesThePermissionsOutOfAccessTokens(t *testing.T) {
	f := newFixture(t)
	for _, step := range []func() error{
		func() error { return directory.CreatePermission(ctx, f.pool, "acme", "invoice:read") },
		func() error {
			return directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "accountant", Permissions: []string{"invoice:read"}})
		},
		func() error { return directory.AssignRole(ctx, f.pool, "acme", f.user.ID, "accountant") },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	// The default has both claims.
	first := f.start(t, f.backend)
	if c := claims(t, first.Access); !reflect.DeepEqual(c["roles"], []any{"accountant"}) || !reflect.DeepEqual(c["permissions"], []any{"invoice:read"}) {
		t.Fatalf("default claims %v", c)
	}
	s := directory.DefaultSettings
	s.TokenClaims = directory.TokenClaimsRolesOnly
	if err := directory.UpdateSettings(ctx, f.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	if got, err := directory.GetSettings(ctx, f.pool, "acme"); err != nil || got.TokenClaims != directory.TokenClaimsRolesOnly || !got.RolesOnly() {
		t.Fatalf("%+v %v", got, err)
	}
	// A new sign-in and a refresh of the older session both read the setting.
	refreshed, err := f.refresh(f.backend, first.Refresh)
	if err != nil {
		t.Fatal(err)
	}
	for name, access := range map[string]string{"sign-in": f.start(t, f.backend).Access, "refresh": refreshed.Access} {
		c := claims(t, access)
		if _, ok := c["permissions"]; ok || !reflect.DeepEqual(c["roles"], []any{"accountant"}) {
			t.Errorf("%s: claims %v", name, c)
		}
	}
	// An empty value keeps the setting, and an unknown one is refused.
	s.TokenClaims = ""
	if err := directory.UpdateSettings(ctx, f.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	if got, _ := directory.GetSettings(ctx, f.pool, "acme"); got.TokenClaims != directory.TokenClaimsRolesOnly {
		t.Errorf("an empty value changed the setting to %q", got.TokenClaims)
	}
	s.TokenClaims = "none"
	if err := directory.UpdateSettings(ctx, f.pool, "acme", s); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("unknown value: %v", err)
	}
	// Back to both.
	s.TokenClaims = directory.TokenClaimsFull
	if err := directory.UpdateSettings(ctx, f.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	if c := claims(t, f.start(t, f.backend).Access); !reflect.DeepEqual(c["permissions"], []any{"invoice:read"}) {
		t.Errorf("claims %v", c)
	}
}

// While the encryption key is rotated, one replica may rotate a refresh token
// and another, with the other key first, answer the repeat.
func TestRepeatInGraceAcrossEncryptionKeys(t *testing.T) {
	f := newFixture(t)
	replica := func(first, second byte) *session.Service {
		box, err := encrypt.New(bytes.Repeat([]byte{first}, 32), bytes.Repeat([]byte{second}, 32))
		if err != nil {
			t.Fatal(err)
		}
		return session.NewService(f.pool, box, token.NewIssuer(keys.NewStore(f.pool, box)))
	}
	started := f.start(t, f.backend)
	step1, step2 := f, f
	step1.service, step2.service = replica(7, 8), replica(8, 7)
	for _, pair := range [][2]fixture{{step1, step2}, {step2, step1}} {
		first, err := pair[0].refresh(f.backend, started.Refresh)
		if err != nil {
			t.Fatal(err)
		}
		repeated, err := pair[1].refresh(f.backend, started.Refresh)
		if err != nil || repeated.Refresh != first.Refresh {
			t.Fatalf("the repeat on the other replica: %v", err)
		}
		started = first
	}
}
