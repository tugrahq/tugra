package totp

import (
	"context"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
)

func TestRepeatedWrongCodesWarnTheUserOnce(t *testing.T) {
	f := setup(t)
	var warned []audit.Event
	recorder := audit.NewRecorder(f.pool, f.store.logger)
	recorder.Notify = func(_ context.Context, e audit.Event) {
		if e.Action == "user.mfa_wrong_codes" {
			warned = append(warned, e)
		}
	}
	f.store.WithRecoveryAudit(recorder)
	secret := f.enrol(t)
	wrong := "000000"
	for _, offset := range []int64{-1, 0, 1} {
		if wrong == f.codeAt(t, secret, offset) {
			wrong = "111111"
		}
	}
	// A recovery code that does not work counts like a wrong code. Input that
	// is no code at all does not.
	for i, input := range []string{"nonsense", wrong, "aaaaa-aaaaa", wrong, wrong, wrong, wrong, wrong} {
		if err := f.store.Verify(ctx, "acme", f.ada, input); err == nil {
			t.Fatalf("attempt %d was accepted", i)
		}
		want := 0
		if i >= 3 {
			want = 1
		}
		if len(warned) != want {
			t.Fatalf("after attempt %d: %d warnings, want %d", i, len(warned), want)
		}
	}
	if warned[0].Tenant != "acme" || warned[0].Outcome != audit.Success || warned[0].Target.ID == "" {
		t.Errorf("event = %+v", warned[0])
	}
}
