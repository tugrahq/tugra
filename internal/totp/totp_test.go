package totp

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

var (
	ctx     = context.Background()
	discard = slog.New(slog.DiscardHandler)
)

type fixture struct {
	pool        *pgxpool.Pool
	store       *Store
	ada, globex pgtype.UUID
	now         time.Time
}

func setup(t *testing.T) *fixture {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	f := &fixture{pool: pool, now: time.Unix(1_800_000_015, 0)}
	for tenant, id := range map[string]*pgtype.UUID{"acme": &f.ada, "globex": &f.globex} {
		if err := directory.CreateTenant(ctx, pool, tenant, tenant); err != nil {
			t.Fatal(err)
		}
		u, err := directory.CreateUser(ctx, pool, tenant, directory.NewUser{
			Profile: directory.Profile{Username: "ada"}, Password: "a long password",
		})
		if err != nil {
			t.Fatal(err)
		}
		*id = u.ID
	}
	f.store = f.storeWith(t, 1)
	return f
}

// storeWith returns a Store, as another replica has one, whose keys are made of
// the fill bytes; the first one encrypts.
func (f *fixture) storeWith(t *testing.T, fills ...byte) *Store {
	t.Helper()
	var keys [][]byte
	for _, k := range fills {
		keys = append(keys, bytes.Repeat([]byte{k}, 32))
	}
	box, err := encrypt.New(keys[0], keys[1:]...)
	if err != nil {
		t.Fatal(err)
	}
	s := NewStore(f.pool, box, ratelimit.New(f.pool, []byte("counters")), discard)
	s.now = func() time.Time { return f.now }
	return s
}

// codeAt is the code an authenticator app shows, offset steps away from now.
func (f *fixture) codeAt(t *testing.T, secret string, offset int64) string {
	t.Helper()
	raw, err := encoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return code(raw, step(f.now)+offset, digits)
}

// enrol gives ada of acme a confirmed factor and moves to a later step.
func (f *fixture) enrol(t *testing.T) string {
	t.Helper()
	e, err := f.store.Enroll(ctx, "acme", f.ada, "Acme", "ada")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Confirm(ctx, "acme", f.ada, f.codeAt(t, e.Secret, 0)); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(5 * period)
	return e.Secret
}

func (f *fixture) confirmed(t *testing.T, tenant string, user pgtype.UUID) bool {
	t.Helper()
	ok, err := f.store.Confirmed(ctx, tenant, user)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func (f *fixture) count(t *testing.T) (n int) {
	t.Helper()
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM totp_factors").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The vectors of RFC 6238, appendix B, for SHA-1.
func TestRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		if got := code(secret, step(time.Unix(unix, 0)), 8); got != want {
			t.Errorf("at %d: %s, want %s", unix, got, want)
		}
		if got := code(secret, step(time.Unix(unix, 0)), 6); got != want[2:] {
			t.Errorf("at %d with 6 digits: %s, want %s", unix, got, want[2:])
		}
	}
}

func TestParseCode(t *testing.T) {
	for in, want := range map[string]string{"123456": "123456", "123 456": "123456", " 000000 ": "000000"} {
		if got, ok := parseCode(in); !ok || got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "12345", "1234567", "12345a", "-12345", "１２３４５６", "123\t456", "123456" + strings.Repeat(" ", 100)} {
		if got, ok := parseCode(in); ok {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func FuzzParseCode(f *testing.F) {
	for _, seed := range []string{"123456", "123 456", "", "1234567", "abcdef", "１２３４５６"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, ok := parseCode(in)
		if !ok {
			return
		}
		if len(got) != digits || strings.Trim(got, "0123456789") != "" || strings.ReplaceAll(in, " ", "") != got {
			t.Errorf("%q: %q", in, got)
		}
	})
}

func TestEnrolment(t *testing.T) {
	f := setup(t)
	e, err := f.store.Enroll(ctx, "acme", f.ada, "Acme: Inc & co", "ada@example.com")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := encoding.DecodeString(e.Secret)
	if err != nil || len(raw) < 20 {
		t.Fatalf("the secret has %d bytes: %v", len(raw), err)
	}
	u, err := url.Parse(e.URI)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || strings.Contains(e.URI, "+") {
		t.Fatalf("URI %q: %v", e.URI, err)
	}
	q := u.Query()
	if u.Path != "/Acme Inc & co:ada@example.com" || q.Get("issuer") != "Acme Inc & co" || q.Get("secret") != e.Secret ||
		q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Errorf("URI %q", e.URI)
	}

	var stored []byte
	if err := f.pool.QueryRow(ctx, "SELECT secret FROM totp_factors WHERE tenant_id = 'acme'").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, raw) || bytes.Contains(stored, []byte(e.Secret)) {
		t.Error("the secret is stored in plain")
	}

	// An unconfirmed factor is not a factor.
	if f.confirmed(t, "acme", f.ada) {
		t.Error("confirmed before the first code")
	}
	if err := f.store.Verify(ctx, "acme", f.ada, f.codeAt(t, e.Secret, 0)); !errors.Is(err, ErrNoFactor) {
		t.Errorf("checked against an unconfirmed factor: %v", err)
	}

	// A new enrolment replaces an unconfirmed one.
	second, err := f.store.Enroll(ctx, "acme", f.ada, "Acme", "ada")
	if err != nil || second.Secret == e.Secret {
		t.Fatalf("second enrolment: %v", err)
	}
	if err := f.store.Confirm(ctx, "acme", f.ada, f.codeAt(t, e.Secret, 0)); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("the replaced secret confirms: %v", err)
	}
	if err := f.store.Confirm(ctx, "acme", f.ada, f.codeAt(t, second.Secret, 0)); err != nil {
		t.Fatal(err)
	}
	if !f.confirmed(t, "acme", f.ada) {
		t.Error("not confirmed")
	}

	// A confirmed factor is not replaced or confirmed again.
	if _, err := f.store.Enroll(ctx, "acme", f.ada, "Acme", "ada"); !errors.Is(err, ErrEnrolled) {
		t.Errorf("enrolled over a confirmed factor: %v", err)
	}
	f.now = f.now.Add(period)
	if err := f.store.Confirm(ctx, "acme", f.ada, f.codeAt(t, second.Secret, 0)); !errors.Is(err, ErrEnrolled) {
		t.Errorf("confirmed twice: %v", err)
	}
	if err := f.store.Verify(ctx, "acme", f.ada, f.codeAt(t, second.Secret, 0)); err != nil {
		t.Errorf("the factor changed: %v", err)
	}
}

func TestOnlyAnActiveUserEnrols(t *testing.T) {
	f := setup(t)
	if _, err := f.store.Enroll(ctx, "acme", f.globex, "Acme", "ada"); !errors.Is(err, ErrNoUser) {
		t.Errorf("a user of another tenant: %v", err)
	}
	if err := directory.SetState(ctx, f.pool, "acme", f.ada, "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Enroll(ctx, "acme", f.ada, "Acme", "ada"); !errors.Is(err, ErrNoUser) {
		t.Errorf("a suspended user: %v", err)
	}
}

func TestSkewAndReplay(t *testing.T) {
	f := setup(t)
	secret := f.enrol(t)
	for _, offset := range []int64{-2, 2} {
		if err := f.store.Verify(ctx, "acme", f.ada, f.codeAt(t, secret, offset)); !errors.Is(err, ErrInvalidCode) {
			t.Errorf("%d steps away: %v", offset, err)
		}
	}
	for _, offset := range []int64{-1, 0, 1} {
		c := f.codeAt(t, secret, offset)
		if err := f.store.Verify(ctx, "acme", f.ada, c); err != nil {
			t.Fatalf("%d steps away: %v", offset, err)
		}
		if err := f.store.Verify(ctx, "acme", f.ada, c); !errors.Is(err, ErrInvalidCode) {
			t.Errorf("%d steps away, used twice: %v", offset, err)
		}
	}
	// An older code than the last used one does not work either.
	if err := f.store.Verify(ctx, "acme", f.ada, f.codeAt(t, secret, 0)); !errors.Is(err, ErrInvalidCode) {
		t.Errorf("a step before the last used one: %v", err)
	}
}

func TestACodeWorksOnceAcrossReplicas(t *testing.T) {
	f := setup(t)
	secret := f.enrol(t)
	replicas := []*Store{f.storeWith(t, 1), f.storeWith(t, 1)}
	for round := range 10 {
		c := f.codeAt(t, secret, 0)
		// As many as the limit lets through, so that all reach the check.
		errs := make([]error, ratelimit.TOTP.User.Max)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { errs[i] = replicas[i%2].Verify(ctx, "acme", f.ada, c) })
		}
		wg.Wait()
		used := 0
		for _, err := range errs {
			switch {
			case err == nil:
				used++
			case !errors.Is(err, ErrInvalidCode) && !errors.As(err, new(*ratelimit.LimitedError)):
				t.Fatal(err)
			}
		}
		if used != 1 {
			t.Fatalf("round %d: the code worked %d times", round, used)
		}
		f.now = f.now.Add(period)
		if _, err := f.pool.Exec(ctx, "DELETE FROM rate_limits"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWrongCodesLockTheUserOut(t *testing.T) {
	f := setup(t)
	secret := f.enrol(t)
	right := f.codeAt(t, secret, 0)
	wrong := "000000"
	for _, offset := range []int64{-1, 0, 1} {
		if wrong == f.codeAt(t, secret, offset) {
			wrong = "111111"
		}
	}
	for i := range ratelimit.TOTP.User.Max {
		if err := f.store.Verify(ctx, "acme", f.ada, wrong); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	var limited *ratelimit.LimitedError
	if err := f.store.Verify(ctx, "acme", f.ada, right); !errors.As(err, &limited) || limited.RetryAfter <= 0 {
		t.Fatalf("over the limit, with the right code: %v", err)
	}
	// What a right password or a password reset clears does not clear this.
	limiter := ratelimit.New(f.pool, []byte("counters"))
	if err := limiter.ClearUser(ctx, ratelimit.SignIn, "acme", directory.UUIDString(f.ada), "ada"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Verify(ctx, "acme", f.ada, right); !errors.As(err, &limited) {
		t.Fatalf("after clearing sign-in: %v", err)
	}
	// A reset of the factor starts over.
	if err := f.store.Remove(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	f.enrol(t)
}

func TestARightCodeClearsTheCounter(t *testing.T) {
	f := setup(t)
	secret := f.enrol(t)
	for range ratelimit.TOTP.User.Max * 2 {
		if err := f.store.Verify(ctx, "acme", f.ada, f.codeAt(t, secret, 0)); err != nil {
			t.Fatal(err)
		}
		f.now = f.now.Add(period)
	}
}

func TestFactorsStayInTheirTenant(t *testing.T) {
	f := setup(t)
	secret := f.enrol(t)
	c := f.codeAt(t, secret, 0)
	if f.confirmed(t, "globex", f.ada) || f.confirmed(t, "globex", f.globex) {
		t.Error("another tenant sees the factor")
	}
	for name, err := range map[string]error{
		"check": f.store.Verify(ctx, "globex", f.ada, c), "confirm": f.store.Confirm(ctx, "globex", f.ada, c),
		"remove": f.store.Remove(ctx, "globex", f.ada),
	} {
		if !errors.Is(err, ErrNoFactor) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := f.store.Verify(ctx, "acme", f.ada, c); err != nil {
		t.Errorf("the factor changed: %v", err)
	}
	// A secret copied to another user does not decrypt.
	if _, err := f.pool.Exec(ctx, `INSERT INTO totp_factors (tenant_id, user_id, secret, confirmed_at)
		SELECT 'globex', $1, secret, now() FROM totp_factors WHERE tenant_id = 'acme'`, f.globex); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Verify(ctx, "globex", f.globex, c); err == nil || errors.Is(err, ErrInvalidCode) {
		t.Errorf("a copied secret: %v", err)
	}
}

func TestRemoveAndDeleteUser(t *testing.T) {
	f := setup(t)
	if err := f.store.Remove(ctx, "acme", f.ada); !errors.Is(err, ErrNoFactor) {
		t.Errorf("remove nothing: %v", err)
	}
	f.enrol(t)
	if err := f.store.Remove(ctx, "acme", f.ada); err != nil || f.confirmed(t, "acme", f.ada) {
		t.Fatalf("remove: %v", err)
	}
	f.enrol(t)
	if err := directory.SetState(ctx, f.pool, "acme", f.ada, "deleted"); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t); n != 0 {
		t.Errorf("%d factors of a deleted user", n)
	}
}

func TestPurge(t *testing.T) {
	f := setup(t)
	f.enrol(t) // confirmed, and old below: it stays
	if _, err := f.store.Enroll(ctx, "globex", f.globex, "Globex", "ada"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Purge(ctx); err != nil || f.count(t) != 2 {
		t.Fatalf("a new enrolment was purged: %v", err)
	}
	if _, err := f.pool.Exec(ctx, "UPDATE totp_factors SET created_at = now() - interval '25 hours'"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Purge(ctx); err != nil || f.count(t) != 1 || !f.confirmed(t, "acme", f.ada) {
		t.Fatalf("abandoned enrolment: %v", err)
	}
	// A replica of the previous release deletes a user without the factor.
	if _, err := f.pool.Exec(ctx, "UPDATE users SET state = 'deleted', email = NULL, username = NULL, password_hash = NULL WHERE tenant_id = 'acme'"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Purge(ctx); err != nil || f.count(t) != 0 {
		t.Fatalf("factor of a deleted user: %v", err)
	}
}

func TestKeyRotation(t *testing.T) {
	f := setup(t)
	secret := f.enrol(t)
	rotating := f.storeWith(t, 2, 1)
	if n, err := rotating.Pending(ctx); err != nil || n != 1 {
		t.Fatalf("pending = %d, %v", n, err)
	}
	if n, err := rotating.Reencrypt(ctx); err != nil || n != 1 {
		t.Fatalf("moved = %d, %v", n, err)
	}
	if n, err := rotating.Pending(ctx); err != nil || n != 0 {
		t.Fatalf("pending = %d, %v", n, err)
	}
	if err := f.storeWith(t, 2).Verify(ctx, "acme", f.ada, f.codeAt(t, secret, 0)); err != nil {
		t.Fatalf("with the new key: %v", err)
	}
	// A key that is not configured is named, and the value stays.
	other := f.storeWith(t, 3)
	if n, err := other.Reencrypt(ctx); err == nil || n != 0 || !strings.Contains(err.Error(), "acme") {
		t.Fatalf("moved = %d, %v", n, err)
	}
}

func TestReset(t *testing.T) {
	f := setup(t)
	if err := f.store.Reset(ctx, "acme", f.ada); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("no factor: %v", err)
	}
	if err := f.store.Reset(ctx, "acme", pgtype.UUID{Valid: true}); !errors.Is(err, ErrNoUser) {
		t.Fatalf("no user: %v", err)
	}
	secret := f.enrol(t)
	// The lockout ends with the reset, a user of another tenant is left alone.
	wrong := "000000"
	for _, offset := range []int64{-1, 0, 1} {
		if wrong == f.codeAt(t, secret, offset) {
			wrong = "111111"
		}
	}
	for range ratelimit.TOTP.User.Max {
		_ = f.store.Verify(ctx, "acme", f.ada, wrong)
	}
	if _, err := f.pool.Exec(ctx, "INSERT INTO sso_sessions (tenant_id, user_id, token_hash) VALUES ('acme', $1, 'a'), ('globex', $2, 'a')", f.ada, f.globex); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Reset(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	if f.confirmed(t, "acme", f.ada) {
		t.Error("the factor is still there")
	}
	var open int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM sso_sessions WHERE ended_at IS NULL").Scan(&open); err != nil || open != 1 {
		t.Errorf("%d sessions open, want the one of the other tenant: %v", open, err)
	}
	f.enrol(t) // not locked out
}

// A code that was right, and a reset that was done, are not undone by counters
// that cannot be cleared; the failure is logged with the tenant.
func TestCountersThatCannotBeClearedAreLogged(t *testing.T) {
	f := setup(t)
	var logs bytes.Buffer
	f.store.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	secret := f.enrol(t)
	if _, err := f.pool.Exec(ctx, `
		CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$;
		CREATE TRIGGER refuse_delete BEFORE DELETE ON rate_limits FOR EACH ROW EXECUTE FUNCTION refuse_delete()`); err != nil {
		t.Fatal(err)
	}
	// The order matters: a reset removes the factor that verify needs, so the
	// cases run in a fixed order (a map would pick one at random). The failed
	// attempt gives the user a counter that the reset has to delete; the trigger
	// only fires for a row that exists.
	wrong := "000000"
	for _, offset := range []int64{-1, 0, 1} {
		if wrong == f.codeAt(t, secret, offset) {
			wrong = "111111"
		}
	}
	if err := f.store.Verify(ctx, "acme", f.ada, wrong); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("wrong code: %v", err)
	}
	for _, c := range []struct {
		name string
		run  func() error
	}{
		{"verify", func() error { return f.store.Verify(ctx, "acme", f.ada, f.codeAt(t, secret, 0)) }},
		{"reset", func() error { return f.store.Reset(ctx, "acme", f.ada) }},
	} {
		name, run := c.name, c.run
		logs.Reset()
		if err := run(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(logs.String(), "cannot reset the attempts") || !strings.Contains(logs.String(), `"tenant":"acme"`) {
			t.Errorf("%s logs: %s", name, logs.String())
		}
	}
}
