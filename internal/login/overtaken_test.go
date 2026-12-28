package login_test

import (
	"net/http"
	"testing"
)

func TestAPasswordChangeOnTheAccountPageThatAResetOvertookIsRefused(t *testing.T) {
	f := newFixture(t)
	cookie := f.browser(t)
	// The sessions of the user end between the proof of the old password, which
	// clears the attempts, and the change.
	f.exec(t, `CREATE FUNCTION overtake() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN UPDATE users SET session_epoch = session_epoch + 1; RETURN NULL; END'`)
	f.exec(t, `CREATE TRIGGER overtake AFTER DELETE ON rate_limits FOR EACH STATEMENT EXECUTE FUNCTION overtake()`)
	if res := f.change(t, cookie, password, newPassword); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d %s", res.StatusCode, res.body)
	}
	if !f.canSignIn(t, password) {
		t.Error("the password changed")
	}
}
