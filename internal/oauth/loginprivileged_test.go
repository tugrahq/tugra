package oauth_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

// operator gives ada a permission of Tugra.
func (f *authFixture) operator(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "operator", Permissions: []string{"tugra:users:read"}}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(ctx, f.pool, "acme", f.ada.ID, "operator"); err != nil {
		t.Fatal(err)
	}
}

// A login application cannot sign in a user who holds a permission of Tugra.
func TestLoginChallengeRefusesAPrivilegedSubject(t *testing.T) {
	f := newAuthFixture(t)
	f.operator(t)
	s := f.start(t, custom())
	wantJSONError(t, f.accept(t, s.challenge, f.ada), http.StatusBadRequest, "invalid_subject")
	events := f.auditActions(t, "acme", "login_challenge.accept")
	if len(events) != 1 || events[0].Outcome != "failure" || events[0].Details["reason"] != "privileged_subject" {
		t.Errorf("%+v", events)
	}
	// The challenge is not used up: the application can accept another user.
	f.redirectTo(t, f.accept(t, s.challenge, f.bob))
}

// A permission that is granted after the accept stops the sign-in too, before
// a second factor is asked for or enrolled, and after it.
func TestLoginChallengePermissionGrantedAfterTheAccept(t *testing.T) {
	refused := func(t *testing.T, f *authFixture, res reply) {
		t.Helper()
		wantError(t, res, "access_denied")
		if ssoCookie(res) != nil || f.ssoCount(t) != 0 {
			t.Error("signed in")
		}
	}
	t.Run("before the browser comes back", func(t *testing.T) {
		for _, policy := range []string{"optional", "required"} {
			f := newAuthFixture(t)
			f.policy(t, policy)
			s := f.start(t, custom())
			to := f.redirectTo(t, f.accept(t, s.challenge, f.ada))
			f.operator(t)
			refused(t, f, f.follow(t, to, s.cookie))
		}
	})
	t.Run("during the second factor", func(t *testing.T) {
		f := newAuthFixture(t)
		secret := f.withFactor(t)
		s := f.start(t, custom())
		step := stepOf(t, f.follow(t, f.redirectTo(t, f.accept(t, s.challenge, f.ada)), s.cookie))
		f.operator(t)
		refused(t, f, f.code(t, step, totpCode(t, secret, 0)))
	})
}
