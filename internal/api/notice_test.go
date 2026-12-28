package api_test

import (
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
)

// noticeFixture is a fixture whose system realm has an SMTP server.
func noticeFixture(t *testing.T) (fixture, *mailtest.Server) {
	t.Helper()
	f := newFixture(t)
	server := mailtest.Start(t, mailtest.Options{Password: smtpPassword})
	f.roots(server.Roots)
	err := f.mail.Put(ctx, directory.SystemTenant, mail.Settings{Host: mailtest.Host, Port: server.Port, Username: "mailer", Password: smtpPassword, From: "no-reply@example.com"}, true)
	if err != nil {
		t.Fatal(err)
	}
	return f, server
}

// notices delivers the queue and returns the recipients and the texts of what
// the server got since the last call.
func notices(t *testing.T, f fixture, server *mailtest.Server, seen *int) (to []string, text string) {
	t.Helper()
	if err := f.queue.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	for _, m := range server.Messages()[*seen:] {
		to = append(to, m.To)
		text += m.Data
	}
	*seen = len(server.Messages())
	return to, text
}

func TestAdministratorChangesQueueOneNoticeEach(t *testing.T) {
	f, server := noticeFixture(t)
	seen := 0
	s := signIn(t, f, "acme", "ada@acme.example")
	user := "/tenants/acme/users/" + s.user.Subject()

	// One session is not all of them.
	f.expect(t, 204, f.root, "DELETE", user+"/sessions/"+s.directID, nil)
	if to, _ := notices(t, f, server, &seen); len(to) != 0 {
		t.Errorf("one session: %v", to)
	}
	f.expect(t, 204, f.root, "DELETE", user+"/sessions", nil)
	if to, text := notices(t, f, server, &seen); len(to) != 1 || !strings.Contains(text, "All your sessions were ended by someone else") {
		t.Errorf("sessions: %v %s", to, text)
	}
	f.expect(t, 204, f.root, "PUT", user+"/password", map[string]any{"password": "another correct horse"})
	if to, text := notices(t, f, server, &seen); len(to) != 1 || to[0] != "ada@acme.example" || !strings.Contains(text, "An administrator set a new password") {
		t.Errorf("password: %v %s", to, text)
	}
	f.factor(t, "acme", s.user.ID)
	f.expect(t, 204, f.root, "DELETE", user+"/mfa", nil)
	if to, text := notices(t, f, server, &seen); len(to) != 1 || !strings.Contains(text, "second factor was reset by an administrator") {
		t.Errorf("mfa: %v %s", to, text)
	}
	// A user without a factor leaves no event, so no notice.
	f.expectError(t, 404, "not_found", f.root, "DELETE", user+"/mfa", nil)
	// A refused change is not a change.
	f.expectError(t, 403, "insufficient_permission", f.readonly, "PUT", user+"/password", map[string]any{"password": "another correct horse"})
	f.expectError(t, 400, "invalid_request", f.root, "PUT", user+"/password", map[string]any{"password": "x"})
	if to, _ := notices(t, f, server, &seen); len(to) != 0 {
		t.Errorf("refused: %v", to)
	}
}

func TestANewEmailAddressIsToldToTheOldOne(t *testing.T) {
	f, server := noticeFixture(t)
	seen := 0
	s := signIn(t, f, "acme", "ada@acme.example")
	user := "/tenants/acme/users/" + s.user.Subject()

	// The same address, in another case, or another name, changes no address.
	f.expect(t, 200, f.root, "PUT", user, map[string]any{"email": "ADA@acme.example", "name": "Ada"})
	if to, _ := notices(t, f, server, &seen); len(to) != 0 {
		t.Errorf("no change: %v", to)
	}
	f.expect(t, 200, f.root, "PUT", user, map[string]any{"email": "ada@new.example"})
	to, text := notices(t, f, server, &seen)
	if len(to) != 1 || to[0] != "ada@acme.example" || strings.Contains(text, "new.example") || !strings.Contains(text, "email address of your account was changed") {
		t.Errorf("%v %s", to, text)
	}
}

func TestTheSettingSwitchesNoticesOff(t *testing.T) {
	f, server := noticeFixture(t)
	seen := 0
	s := signIn(t, f, "acme", "ada@acme.example")
	user := "/tenants/acme/users/" + s.user.Subject()
	const path = "/tenants/acme/settings"

	get := func() any { return f.expect(t, 200, f.root, "GET", path, nil).body["security_notices"] }
	if get() != "on" {
		t.Fatalf("default %v", get())
	}
	body := func(extra map[string]any) map[string]any {
		b := map[string]any{"refresh_idle_seconds": 86400, "refresh_max_seconds": 172800}
		for k, v := range extra {
			b[k] = v
		}
		return b
	}
	f.expectError(t, 400, "invalid_request", f.root, "PUT", path, body(map[string]any{"security_notices": "maybe"}))
	if r := f.expect(t, 200, f.root, "PUT", path, body(map[string]any{"security_notices": "off"})); r.body["security_notices"] != "off" || get() != "off" {
		t.Fatalf("%s", r.raw)
	}
	f.expect(t, 204, f.root, "PUT", user+"/password", map[string]any{"password": "another correct horse"})
	f.expect(t, 200, f.root, "PUT", user, map[string]any{"email": "ada@new.example"})
	if to, _ := notices(t, f, server, &seen); len(to) != 0 {
		t.Errorf("off: %v", to)
	}
	// A request that leaves the value out keeps it, and says so.
	if r := f.expect(t, 200, f.root, "PUT", path, body(nil)); r.body["security_notices"] != "off" || get() != "off" {
		t.Errorf("%s", r.raw)
	}
	f.expect(t, 200, f.root, "PUT", path, body(map[string]any{"security_notices": "on"}))
	f.expect(t, 204, f.root, "PUT", user+"/password", map[string]any{"password": "yet another horse"})
	if to, _ := notices(t, f, server, &seen); len(to) != 1 {
		t.Errorf("on again: %v", to)
	}
	events, err := audit.List(ctx, f.pool, "acme", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var seenValues []any
	for _, e := range events {
		if e.Action == "settings.update" {
			seenValues = append(seenValues, e.Details["security_notices"])
		}
	}
	if len(seenValues) != 3 || seenValues[0] != "on" || seenValues[1] != "off" || seenValues[2] != "off" {
		t.Errorf("audit details %v", seenValues)
	}
}

func TestAFailingQueueDoesNotFailTheChange(t *testing.T) {
	f, _ := noticeFixture(t)
	s := signIn(t, f, "acme", "ada@acme.example")
	user := "/tenants/acme/users/" + s.user.Subject()
	if _, err := f.pool.Exec(ctx, "ALTER TABLE email_queue RENAME TO email_queue_gone"); err != nil {
		t.Fatal(err)
	}
	f.factor(t, "acme", s.user.ID)
	f.expect(t, 204, f.root, "DELETE", user+"/mfa", nil)
	f.expect(t, 204, f.root, "PUT", user+"/password", map[string]any{"password": "another correct horse"})
	f.expect(t, 204, f.root, "DELETE", user+"/sessions", nil)
	if f.factors(t, "acme", s.user.ID) != 0 {
		t.Error("the second factor was not reset")
	}
}

// A change of the email server or of a sign-in source is told to the
// administrators of the tenant, and to no other user.
func TestAdministratorsAreToldOfChangedSourceSettings(t *testing.T) {
	f, server := noticeFixture(t)
	seen := 0
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "boss", Permissions: directory.ManagementPermissions}); err != nil {
		t.Fatal(err)
	}
	// A user who may only read the settings is not one of them.
	if err := directory.CreateRole(ctx, f.pool, "acme", directory.Role{ID: "looker", Permissions: []string{"tugra:settings:read"}}); err != nil {
		t.Fatal(err)
	}
	for email, role := range map[string]string{"admin@acme.example": "boss", "looker@acme.example": "looker", "user@acme.example": ""} {
		u, err := directory.CreateUser(ctx, f.pool, "acme", directory.NewUser{Profile: directory.Profile{Email: email}, Password: "correct horse battery"})
		if err != nil {
			t.Fatal(err)
		}
		if role != "" {
			if err := directory.AssignRole(ctx, f.pool, "acme", u.ID, role); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.expect(t, 200, f.root, "PUT", "/tenants/acme/identity-providers/corp", entra("secret-value"))
	to, text := notices(t, f, server, &seen)
	if len(to) != 1 || to[0] != "admin@acme.example" || !strings.Contains(text, "external sign-in source") {
		t.Errorf("provider: %v %s", to, text)
	}
	f.expect(t, 204, f.root, "DELETE", "/tenants/acme/identity-providers/corp", nil)
	if to, _ := notices(t, f, server, &seen); len(to) != 1 {
		t.Errorf("removal: %v", to)
	}
}
