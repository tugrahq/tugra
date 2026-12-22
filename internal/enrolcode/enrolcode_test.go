package enrolcode_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/enrolcode/enrolcodetest"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

var (
	ctx     = context.Background()
	discard = slog.New(slog.DiscardHandler)
)

type fixture struct {
	pool        *pgxpool.Pool
	kit         *enrolcodetest.Kit
	store       *enrolcode.Store
	ada, bob    directory.User // acme
	globexAda   directory.User
	unconfirmed directory.User // acme, email not verified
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
	box, err := encrypt.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{pool: pool}
	f.kit = enrolcodetest.New(t, pool, box, ratelimit.New(pool, box.Derive("ratelimit")), discard)
	f.store = f.kit.Store
	user := func(tenant, email string, verified bool) directory.User {
		u, err := directory.CreateUser(ctx, pool, tenant, directory.NewUser{Profile: directory.Profile{Email: email}, Password: "a long password"})
		if err != nil {
			t.Fatal(err)
		}
		if verified {
			if err := directory.MarkEmailVerified(ctx, pool, tenant, u.ID); err != nil {
				t.Fatal(err)
			}
			u.EmailVerified = true
		}
		return u
	}
	for _, tenant := range []string{"acme", "globex"} {
		if err := directory.CreateTenant(ctx, pool, tenant, tenant); err != nil {
			t.Fatal(err)
		}
	}
	f.ada = user("acme", "ada@acme.com", true)
	f.bob = user("acme", "bob@acme.com", true)
	f.unconfirmed = user("acme", "eve@acme.com", false)
	f.globexAda = user("globex", "ada@acme.com", true)
	return f
}

func (f *fixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pool.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) issue(t *testing.T) string {
	t.Helper()
	code, err := f.store.Issue(ctx, "acme", f.ada.ID, enrolcode.SourceAdmin)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestCodeShape(t *testing.T) {
	f := setup(t)
	code := f.issue(t)
	if len(code) != 8 || strings.Trim(code, "0123456789") != "" {
		t.Errorf("code %q is not 8 digits", code)
	}
	if enrolcode.Format(code) != code[:4]+" "+code[4:] || enrolcode.Format("12") != "12" {
		t.Errorf("Format %q", enrolcode.Format(code))
	}
}

func TestProveThenSetUpOnce(t *testing.T) {
	f := setup(t)
	code := f.issue(t)
	if ok, err := f.store.Proved(ctx, "acme", f.ada.ID, "signin-1"); err != nil || ok {
		t.Fatalf("proved before the code: %v %v", ok, err)
	}
	// Spaces and a hyphen are how people write it.
	typed := code[:4] + " " + code[4:]
	if source, err := f.store.Prove(ctx, "acme", f.ada.ID, typed, "signin-1"); err != nil || source != enrolcode.SourceAdmin {
		t.Fatalf("prove: %q %v", source, err)
	}
	if ok, _ := f.store.Proved(ctx, "acme", f.ada.ID, "signin-1"); !ok {
		t.Error("not proved for the sign-in that proved it")
	}
	// Another sign-in, which has the code too, cannot use it, and is not proved.
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "signin-2"); !errors.Is(err, enrolcode.ErrInvalid) {
		t.Errorf("the code worked for a second sign-in: %v", err)
	}
	if ok, _ := f.store.Proved(ctx, "acme", f.ada.ID, "signin-2"); ok {
		t.Error("proved for another sign-in")
	}
	// The same sign-in may ask again.
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code[:4]+"-"+code[4:], "signin-1"); err != nil {
		t.Errorf("prove again: %v", err)
	}
	// Used up: gone for good.
	if err := f.store.Forget(ctx, "acme", f.ada.ID); err != nil {
		t.Fatal(err)
	}
	if ok, _ := f.store.Proved(ctx, "acme", f.ada.ID, "signin-1"); ok {
		t.Error("still proved after the code was used")
	}
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "signin-1"); !errors.Is(err, enrolcode.ErrInvalid) {
		t.Errorf("replay: %v", err)
	}
}

func TestFiveWrongTriesDiscardTheCode(t *testing.T) {
	f := setup(t)
	code := f.issue(t)
	wrong := "00000000"
	if code == wrong {
		wrong = "11111111"
	}
	for i := range enrolcode.MaxFailures {
		if _, err := f.store.Prove(ctx, "acme", f.ada.ID, wrong, "s"); !errors.Is(err, enrolcode.ErrInvalid) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	// The right code is of no use now, and nothing says that it was right.
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "s"); !errors.Is(err, enrolcode.ErrInvalid) {
		t.Errorf("the discarded code worked: %v", err)
	}
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_enrolment_codes").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows, %v", n, err)
	}
}

func TestFourWrongTriesLeaveTheCode(t *testing.T) {
	f := setup(t)
	code := f.issue(t)
	wrong := "00000000"
	if code == wrong {
		wrong = "11111111"
	}
	for range enrolcode.MaxFailures - 1 {
		_, _ = f.store.Prove(ctx, "acme", f.ada.ID, wrong, "s")
	}
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "s"); err != nil {
		t.Errorf("the right code after four wrong ones: %v", err)
	}
	// Text that is not a code is not a guess and does not count.
	g := setup(t)
	right := g.issue(t)
	for range 10 {
		_, _ = g.store.Prove(ctx, "acme", g.ada.ID, "abc", "s")
	}
	if _, err := g.store.Prove(ctx, "acme", g.ada.ID, right, "s"); err != nil {
		t.Errorf("malformed tries counted: %v", err)
	}
}

func TestExpiry(t *testing.T) {
	f := setup(t)
	code := f.issue(t)
	f.exec(t, "UPDATE mfa_enrolment_codes SET expires_at = now() - interval '1 second'")
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "s"); !errors.Is(err, enrolcode.ErrInvalid) {
		t.Errorf("an expired code worked: %v", err)
	}
	// A proof expires too.
	code = f.issue(t)
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "s"); err != nil {
		t.Fatal(err)
	}
	f.exec(t, "UPDATE mfa_enrolment_codes SET expires_at = now() - interval '1 second'")
	if ok, _ := f.store.Proved(ctx, "acme", f.ada.ID, "s"); ok {
		t.Error("an expired proof counts")
	}
	if err := f.store.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_enrolment_codes").Scan(&n); err != nil || n != 0 {
		t.Errorf("purge left %d rows, %v", n, err)
	}
}

func TestLifeIsTenMinutes(t *testing.T) {
	f := setup(t)
	f.issue(t)
	var seconds float64
	if err := f.pool.QueryRow(ctx, "SELECT extract(epoch FROM expires_at - created_at) FROM mfa_enrolment_codes").Scan(&seconds); err != nil {
		t.Fatal(err)
	}
	if time.Duration(seconds*float64(time.Second)).Round(time.Second) != 10*time.Minute {
		t.Errorf("life %v s", seconds)
	}
}

func TestBoundToUserAndTenant(t *testing.T) {
	f := setup(t)
	code := f.issue(t)
	if _, err := f.store.Prove(ctx, "acme", f.bob.ID, code, "s"); !errors.Is(err, enrolcode.ErrInvalid) {
		t.Errorf("another user: %v", err)
	}
	if _, err := f.store.Prove(ctx, "globex", f.globexAda.ID, code, "s"); !errors.Is(err, enrolcode.ErrInvalid) {
		t.Errorf("another tenant: %v", err)
	}
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "s"); err != nil {
		t.Errorf("the code of the user: %v", err)
	}
}

func TestNewCodeReplacesTheOld(t *testing.T) {
	f := setup(t)
	first := f.issue(t)
	second := f.issue(t)
	if first != second {
		if _, err := f.store.Prove(ctx, "acme", f.ada.ID, first, "s"); !errors.Is(err, enrolcode.ErrInvalid) {
			t.Errorf("the old code worked: %v", err)
		}
	}
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, second, "s"); err != nil {
		t.Errorf("the new code: %v", err)
	}
	// A new code ends a proof.
	f.issue(t)
	if ok, _ := f.store.Proved(ctx, "acme", f.ada.ID, "s"); ok {
		t.Error("a proof outlived a new code")
	}
}

func TestOnlyHashesAreKept(t *testing.T) {
	f := setup(t)
	code := f.issue(t)
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "binding-value"); err != nil {
		t.Fatal(err)
	}
	var hash, proved []byte
	if err := f.pool.QueryRow(ctx, "SELECT code_hash, proved_for FROM mfa_enrolment_codes").Scan(&hash, &proved); err != nil {
		t.Fatal(err)
	}
	for _, kept := range [][]byte{hash, proved} {
		if len(kept) != 32 || bytes.Contains(kept, []byte(code)) || bytes.Contains(kept, []byte("binding-value")) {
			t.Errorf("a stored value is not a hash: %x", kept)
		}
	}
	// Another key makes other hashes: a copy of the table cannot be searched
	// without it.
	other := enrolcode.NewStore(f.pool, []byte("another key"))
	if _, err := other.Prove(ctx, "acme", f.ada.ID, code, "binding-value"); err == nil {
		t.Error("a store with another key accepted the code")
	}
}

func TestOnlyActiveUsersGetACode(t *testing.T) {
	f := setup(t)
	if _, err := f.store.Issue(ctx, "acme", f.unconfirmed.ID, enrolcode.SourceAdmin); err != nil {
		t.Errorf("an active user without a verified address gets a code from an administrator: %v", err)
	}
	if err := directory.SetState(ctx, f.pool, "acme", f.bob.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Issue(ctx, "acme", f.bob.ID, enrolcode.SourceAdmin); !errors.Is(err, enrolcode.ErrNoUser) {
		t.Errorf("a suspended user: %v", err)
	}
	if _, err := f.store.Issue(ctx, "globex", f.ada.ID, enrolcode.SourceAdmin); !errors.Is(err, enrolcode.ErrNoUser) {
		t.Errorf("a user of another tenant: %v", err)
	}
}

func TestSendByEmail(t *testing.T) {
	f := setup(t)
	svc := f.kit.Service
	// No mail server: no code.
	if err := svc.Send(ctx, "acme", f.ada); !errors.Is(err, mail.ErrNotConfigured) {
		t.Fatalf("without a server: %v", err)
	}
	var n int
	_ = f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_enrolment_codes").Scan(&n)
	if n != 0 {
		t.Errorf("a code was kept without a server")
	}
	f.kit.Configure(t)
	if err := svc.Send(ctx, "acme", f.unconfirmed); !errors.Is(err, mail.ErrNoRecipient) {
		t.Errorf("an address that is not verified: %v", err)
	}
	if err := svc.Send(ctx, directory.SystemTenant, f.ada); !errors.Is(err, mail.ErrNoRecipient) {
		t.Errorf("system realm: %v", err)
	}
	if err := svc.Send(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	code := f.kit.Deliver(t)
	if code == "" {
		t.Fatal("no code in the message")
	}
	msg := f.kit.Mails.Messages()[0]
	if !strings.Contains(msg.To, "ada@acme.com") {
		t.Errorf("sent to %q", msg.To)
	}
	if strings.Contains(strings.ToLower(msg.Data), "http") {
		t.Errorf("the message has a link:\n%s", msg.Data)
	}
	if _, err := f.store.Prove(ctx, "acme", f.ada.ID, code, "s"); err != nil {
		t.Errorf("the emailed code does not work: %v", err)
	}
	var source string
	_ = f.pool.QueryRow(ctx, "SELECT source FROM mfa_enrolment_codes").Scan(&source)
	if source != enrolcode.SourceEmail {
		t.Errorf("source %q", source)
	}
}

func TestSendIsLimitedPerUser(t *testing.T) {
	f := setup(t)
	f.kit.Configure(t)
	for i := range 3 {
		if err := f.kit.Service.Send(ctx, "acme", f.ada); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	var limited *ratelimit.LimitedError
	if err := f.kit.Service.Send(ctx, "acme", f.ada); !errors.As(err, &limited) {
		t.Fatalf("the fourth: %v", err)
	}
	// Another user is not held up by it.
	if err := f.kit.Service.Send(ctx, "acme", f.bob); err != nil {
		t.Errorf("another user: %v", err)
	}
}

func TestUserDeletionAndCascade(t *testing.T) {
	f := setup(t)
	f.issue(t)
	f.exec(t, "DELETE FROM users WHERE tenant_id = 'acme' AND id = $1", pgtype.UUID(f.ada.ID))
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_enrolment_codes").Scan(&n); err != nil || n != 0 {
		t.Errorf("%d rows after the user went, %v", n, err)
	}
}
