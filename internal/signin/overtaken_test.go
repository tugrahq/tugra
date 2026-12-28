package signin_test

import (
	"context"
	"encoding/json"
	"testing"
)

func TestAPasswordChangeThatAResetOvertookIsRefused(t *testing.T) {
	f := newFixture(t)
	// The sessions of the user end between the proof of the old password, which
	// clears the attempts, and the change.
	for _, sql := range []string{
		`CREATE FUNCTION overtake() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN UPDATE users SET session_epoch = session_epoch + 1; RETURN NULL; END'`,
		`CREATE TRIGGER overtake AFTER DELETE ON rate_limits FOR EACH STATEMENT EXECUTE FUNCTION overtake()`,
	} {
		if _, err := f.pool.Exec(context.Background(), sql); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(map[string]string{"login": "ada", "password": "correct horse battery", "new_password": "a brand new password"})
	res := f.send(t, request{path: "/t/acme/change-password", client: "backend", secret: f.secrets["backend"], body: string(b)})
	if res.status != 401 || res.body["error"] != "invalid_credentials" {
		t.Fatalf("%d %s", res.status, res.raw)
	}
}
