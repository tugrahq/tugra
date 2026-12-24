package totp

import (
	"bytes"
	"errors"
	"github.com/jackc/pgx/v5/pgtype"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

func (f *fixture) recoveryCount(t *testing.T) (n int) {
	t.Helper()
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_recovery_codes").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRecoveryCodesNeedAFactor(t *testing.T) {
	f := setup(t)
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("without a factor: %v", err)
	}
	// An enrolment that was not confirmed is no factor.
	if _, err := f.store.Enroll(ctx, "acme", f.ada, "Acme", "ada"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("with an unconfirmed enrolment: %v", err)
	}
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != RecoveryCodes {
		t.Fatalf("%d codes", len(codes))
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 11 || c[5] != '-' || seen[c] || !ParseRecoveryCode(c) {
			t.Fatalf("bad or repeated code %q", c)
		}
		seen[c] = true
	}
	if left, err := f.store.RecoveryCodesLeft(ctx, "acme", f.ada); err != nil || left != RecoveryCodes {
		t.Fatalf("left %d, %v", left, err)
	}
	if _, err := f.store.NewRecoveryCodes(ctx, "globex", f.globex); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("another user: %v", err)
	}
}

func TestOnlyActiveUsersGetRecoveryCodes(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	if _, err := f.pool.Exec(ctx, "UPDATE users SET state = 'suspended' WHERE id = $1", f.ada); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada); !errors.Is(err, ErrNoUser) {
		t.Fatalf("suspended: %v", err)
	}
}

func TestARecoveryCodeWorksOnce(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	// Typed as people do: capitals, spaces, no hyphen.
	typed := strings.ToUpper(strings.ReplaceAll(codes[0], "-", " "))
	used, err := f.store.VerifyFactor(ctx, "acme", f.ada, typed)
	if err != nil || used.Kind != KindRecovery || used.RecoveryLeft != RecoveryCodes-1 {
		t.Fatalf("first use: %+v, %v", used, err)
	}
	if err := f.store.Verify(ctx, "acme", f.ada, codes[0]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("second use: %v", err)
	}
	// Another code still works, through Verify as well.
	if err := f.store.Verify(ctx, "acme", f.ada, codes[1]); err != nil {
		t.Fatal(err)
	}
	if left, _ := f.store.RecoveryCodesLeft(ctx, "acme", f.ada); left != RecoveryCodes-2 {
		t.Fatalf("left %d", left)
	}
}

func TestARecoveryCodeBelongsToItsUserAndTenant(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	// globex has a user with a factor of its own.
	e, err := f.store.Enroll(ctx, "globex", f.globex, "Globex", "ada")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Confirm(ctx, "globex", f.globex, f.codeAt(t, e.Secret, 0)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Verify(ctx, "globex", f.globex, codes[0]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("a code of another tenant: %v", err)
	}
	if left, _ := f.store.RecoveryCodesLeft(ctx, "acme", f.ada); left != RecoveryCodes {
		t.Fatalf("the wrong try used one: %d left", left)
	}
}

func TestConcurrentUseOfOneRecoveryCodeHasOneWinner(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	replicas := []*Store{f.store, f.storeWith(t, 1)}
	for round := range 3 {
		errs := make([]error, ratelimit.TOTP.User.Max)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Go(func() { errs[i] = replicas[i%2].Verify(ctx, "acme", f.ada, codes[round]) })
		}
		wg.Wait()
		won := 0
		for _, err := range errs {
			switch {
			case err == nil:
				won++
			case !errors.Is(err, ErrInvalidCode) && !errors.As(err, new(*ratelimit.LimitedError)):
				t.Fatal(err)
			}
		}
		if won != 1 {
			t.Fatalf("round %d: the code worked %d times", round, won)
		}
		if _, err := f.pool.Exec(ctx, "DELETE FROM rate_limits"); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRegeneratingVoidsTheOldCodes(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	old, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	if f.recoveryCount(t) != RecoveryCodes {
		t.Fatalf("%d rows", f.recoveryCount(t))
	}
	if err := f.store.Verify(ctx, "acme", f.ada, old[0]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("an old code: %v", err)
	}
	if err := f.store.Verify(ctx, "acme", f.ada, fresh[0]); err != nil {
		t.Fatal(err)
	}
}

func TestWrongRecoveryCodesLockTheUserOutOfBothKinds(t *testing.T) {
	f := setup(t)
	secret := f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	for i := range ratelimit.TOTP.User.Max {
		if err := f.store.Verify(ctx, "acme", f.ada, "aaaaa-aaaaa"); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	var limited *ratelimit.LimitedError
	if err := f.store.Verify(ctx, "acme", f.ada, codes[0]); !errors.As(err, &limited) {
		t.Fatalf("a right recovery code over the limit: %v", err)
	}
	if err := f.store.Verify(ctx, "acme", f.ada, f.codeAt(t, secret, 0)); !errors.As(err, &limited) {
		t.Fatalf("a right code of the app over the limit: %v", err)
	}
	if left, _ := f.store.RecoveryCodesLeft(ctx, "acme", f.ada); left != RecoveryCodes {
		t.Fatalf("a refused code was used: %d left", left)
	}
}

func TestARightRecoveryCodeClearsTheCounter(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	for i := range ratelimit.TOTP.User.Max - 1 {
		if err := f.store.Verify(ctx, "acme", f.ada, "aaaaa-aaaaa"); !errors.Is(err, ErrInvalidCode) {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if err := f.store.Verify(ctx, "acme", f.ada, codes[0]); err != nil {
		t.Fatal(err)
	}
	for range ratelimit.TOTP.User.Max - 1 {
		if err := f.store.Verify(ctx, "acme", f.ada, "aaaaa-aaaaa"); !errors.Is(err, ErrInvalidCode) {
			t.Fatal(err)
		}
	}
}

func TestRecoveryCodesLiveAndDieWithTheFactor(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Remove(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	if f.recoveryCount(t) != 0 {
		t.Fatal("Remove left codes")
	}
	if err := f.store.Verify(ctx, "acme", f.ada, codes[0]); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("a code without a factor: %v", err)
	}
	// Reset, the way of an administrator, deletes them too.
	f.enrol(t)
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Reset(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	if f.recoveryCount(t) != 0 {
		t.Fatal("Reset left codes")
	}
	// So does the deletion of the user.
	f.enrol(t)
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	if err := directory.SetState(ctx, f.pool, "acme", f.ada, "deleted"); err != nil {
		t.Fatal(err)
	}
	if f.recoveryCount(t) != 0 {
		t.Fatal("deleting the user left codes")
	}
}

func TestResetRecoveryCodesKeepsTheFactor(t *testing.T) {
	f := setup(t)
	secret := f.enrol(t)
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	if err := f.store.ResetRecoveryCodes(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	if err := f.store.ResetRecoveryCodes(ctx, "acme", f.ada); !errors.Is(err, ErrNoFactor) {
		t.Fatalf("nothing to reset: %v", err)
	}
	if err := f.store.Verify(ctx, "acme", f.ada, f.codeAt(t, secret, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestPurgeDeletesOrphanRecoveryCodes(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if f.recoveryCount(t) != RecoveryCodes {
		t.Fatal("Purge deleted the codes of a factor")
	}
	// A replica of the previous release removes the factor and knows no codes.
	if _, err := f.pool.Exec(ctx, "DELETE FROM totp_factors"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if f.recoveryCount(t) != 0 {
		t.Fatal("Purge left orphan codes")
	}
}

func TestRecoveryCodesAreKeptOnlyAsKeyedHashes(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := f.pool.Query(ctx, "SELECT code_hash FROM mfa_recovery_codes")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var h []byte
		if err := rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		if len(h) != 32 {
			t.Fatalf("a hash of %d bytes", len(h))
		}
		for _, c := range codes {
			plain := strings.ReplaceAll(c, "-", "")
			if bytes.Contains(h, []byte(plain)) {
				t.Fatal("a plain code is stored")
			}
		}
	}
	// Another key makes other hashes: the table alone cannot be searched.
	other := recoveryHash(bytes.Repeat([]byte{9}, 32), "acme", f.ada, strings.ReplaceAll(codes[0], "-", ""))
	var n int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM mfa_recovery_codes WHERE code_hash = $1", other).Scan(&n); err != nil || n != 0 {
		t.Fatalf("found under another key: %d, %v", n, err)
	}
}

func TestRecoveryCodesSurviveKeyRotation(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	rotated := f.storeWith(t, 2, 1) // a new current key, the old one still configured
	if err := rotated.Verify(ctx, "acme", f.ada, codes[0]); err != nil {
		t.Fatalf("after the rotation: %v", err)
	}
	dropped := f.storeWith(t, 3)
	if err := dropped.Verify(ctx, "acme", f.ada, codes[1]); !errors.Is(err, ErrInvalidCode) {
		t.Fatalf("with the old key dropped: %v", err)
	}
}

func TestParseRecoveryCode(t *testing.T) {
	for input, want := range map[string]bool{
		"abcde-fghjk": true, "ABCDE-FGHJK": true, " abcde fghjk ": true, "abcdefghjk": true, "abcde-fghj": false,
		"abcde-fghjkm": false, "abcde-fghio": false, "abcde-fgh01": false, "": false, "123456": false,
		strings.Repeat("a", 100): false,
	} {
		if _, ok := parseRecoveryCode(input); ok != want {
			t.Errorf("%q: %v", input, ok)
		}
	}
	if FormatRecoveryCode("short") != "short" {
		t.Error("a code of the wrong size was formatted")
	}
}

func TestNewRecoveryCodeUsesTheWholeAlphabet(t *testing.T) {
	seen := map[byte]bool{}
	for range 400 {
		c := newRecoveryCode()
		if len(c) != recoveryLength || strings.Trim(c, recoveryAlpha) != "" {
			t.Fatalf("bad code %q", c)
		}
		for i := range len(c) {
			seen[c[i]] = true
		}
	}
	if len(seen) != len(recoveryAlpha) {
		t.Fatalf("%d of %d characters seen", len(seen), len(recoveryAlpha))
	}
}

func TestUsingARecoveryCodeIsAudited(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	codes, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	f.store.logger = slog.New(slog.NewTextHandler(&logs, nil))
	f.store.WithRecoveryAudit(audit.NewRecorder(f.pool, f.store.logger))
	if err := f.store.Verify(ctx, "acme", f.ada, codes[0]); err != nil {
		t.Fatal(err)
	}
	var action, outcome, details string
	if err := f.pool.QueryRow(ctx, "SELECT action, outcome, details::text FROM audit_events WHERE tenant_id = 'acme'").Scan(&action, &outcome, &details); err != nil {
		t.Fatal(err)
	}
	if action != "user.mfa_recovery_use" || outcome != audit.Success || !strings.Contains(details, `"codes_left": 9`) {
		t.Fatalf("%s %s %s", action, outcome, details)
	}
	plain := strings.ReplaceAll(codes[0], "-", "")
	if strings.Contains(details, plain) || strings.Contains(logs.String(), plain) {
		t.Fatal("the code is in the audit event or the log")
	}
}

func TestRecoveryCodesNeedAnActiveUser(t *testing.T) {
	f := setup(t)
	f.enrol(t)
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", pgtype.UUID{Bytes: [16]byte{1}, Valid: true}); !errors.Is(err, ErrNoUser) {
		t.Errorf("unknown user: %v", err)
	}
	if err := directory.SetState(ctx, f.pool, "acme", f.ada, "suspended"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.NewRecoveryCodes(ctx, "acme", f.ada); !errors.Is(err, ErrNoUser) {
		t.Errorf("suspended user: %v", err)
	}
	if f.recoveryCount(t) != 0 {
		t.Error("codes for a user who is not active")
	}
}
