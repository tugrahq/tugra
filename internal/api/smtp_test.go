package api_test

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
)

const smtpPassword = "smtp-password-that-must-not-leak"

func smtpSettings(host string, port int) map[string]any {
	return map[string]any{"host": host, "port": port, "username": "mailer", "password": smtpPassword, "from": "no-reply@example.com"}
}

// auditDump returns every audit event as text.
func (f fixture) auditDump(t *testing.T) string {
	t.Helper()
	var dump strings.Builder
	rows, err := f.pool.Query(ctx, "SELECT row_to_json(a)::text FROM audit_events a ORDER BY id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			t.Fatal(err)
		}
		dump.WriteString(row + "\n")
	}
	return dump.String()
}

func TestSMTPSettings(t *testing.T) {
	f := newFixture(t)
	const path, system = "/tenants/acme/smtp", "/tenants/system/smtp"

	f.expectError(t, 404, "not_found", f.root, "GET", path, nil)
	f.expectError(t, 403, "insufficient_permission", f.limited, "GET", path, nil)
	f.expectError(t, 403, "insufficient_permission", f.limited, "PUT", path, smtpSettings("smtp.example.com", 587))
	f.expectError(t, 403, "insufficient_permission", f.limited, "POST", path+"/test", map[string]any{"to": "a@example.com"})
	// The system settings belong to system administrators.
	if r := f.do(t, f.root, "PUT", system, smtpSettings("smtp.example.com", 587)); r.status != 401 && r.status != 403 {
		t.Errorf("a tenant administrator wrote the system settings: %d", r.status)
	}

	put := f.expect(t, 200, f.root, "PUT", path, smtpSettings("smtp.example.com", 587))
	got := f.expect(t, 200, f.root, "GET", path, nil)
	for _, r := range []reply{put, got} {
		if r.body["password_set"] != true || r.body["locked"] != false || r.body["host"] != "smtp.example.com" ||
			r.body["security"] != "starttls" || strings.Contains(r.raw, smtpPassword) || r.body["password"] != nil {
			t.Errorf("settings: %s", r.raw)
		}
	}
	for _, host := range []string{"127.0.0.1", "10.0.0.1", "localhost", "169.254.169.254"} {
		f.expectError(t, 400, "invalid_request", f.root, "PUT", path, smtpSettings(host, 587))
		f.expect(t, 200, f.system, "PUT", path, smtpSettings(host, 587))
	}
	// Without the password it cannot move to another server.
	moved := smtpSettings("attacker.example.net", 587)
	delete(moved, "password")
	f.expectError(t, 400, "invalid_request", f.root, "PUT", path, moved)
	f.expect(t, 200, f.system, "PUT", system, smtpSettings("10.0.0.25", 25))

	f.expect(t, 204, f.root, "DELETE", path, nil)
	f.expectError(t, 404, "not_found", f.root, "DELETE", path, nil)

	dump := f.auditDump(t)
	for _, want := range []string{`"action":"smtp.update"`, `"removed": true`, `"authenticated": true`} {
		if !strings.Contains(dump, want) {
			t.Errorf("no event with %s", want)
		}
	}
	if strings.Contains(dump, smtpPassword) || strings.Contains(dump, "mailer") {
		t.Error("an event holds the password or the username")
	}
}

func TestSMTPTestMessage(t *testing.T) {
	f := newFixture(t)
	const path = "/tenants/acme/smtp"
	server := mailtest.Start(t, mailtest.Options{Password: smtpPassword})
	f.roots(server.Roots)
	to := func(address string) map[string]any { return map[string]any{"to": address} }

	f.expectError(t, 409, "smtp_not_configured", f.root, "POST", path+"/test", to("ada@example.net"))
	for _, bad := range []any{to("ada"), to("a@example.com, b@example.com"), to("a@example.com\r\nBcc: b@example.com"),
		map[string]any{"to": []string{"a@example.com", "b@example.com"}}, map[string]any{}} {
		f.expectError(t, 400, "invalid_request", f.root, "POST", path+"/test", bad)
	}

	// A name that resolves to an internal address is refused when the message is
	// sent, unless a system administrator wrote the settings.
	f.expect(t, 200, f.root, "PUT", path, smtpSettings(mailtest.Host, server.Port))
	r := f.expect(t, 422, f.root, "POST", path+"/test", to("first@example.net"))
	if r.body["error"] != "smtp_failed" || r.body["error_description"] != "address_not_allowed" || server.Connections() != 0 {
		t.Fatalf("%s, %d connections", r.raw, server.Connections())
	}
	f.expectError(t, 422, "smtp_failed", f.system, "POST", path+"/test", to("second@example.net"))
	f.expect(t, 200, f.system, "PUT", path, smtpSettings(mailtest.Host, server.Port))
	f.expect(t, 204, f.root, "POST", path+"/test", to("ada@example.net"))
	if m := server.Messages(); len(m) != 1 || m[0].To != "ada@example.net" {
		t.Fatalf("messages = %+v", m)
	}
	// The globex administrator has no settings and cannot use those of acme.
	f.expectError(t, 409, "smtp_not_configured", f.globex, "POST", "/tenants/globex/smtp/test", to("ada@example.net"))

	// Three messages to one address in an hour, whoever asks.
	f.expect(t, 204, f.root, "POST", path+"/test", to("ADA@example.net"))
	f.expect(t, 204, f.root, "POST", path+"/test", to("ada@example.net"))
	limited := f.expect(t, 429, f.system, "POST", path+"/test", to("ada@example.net"))
	if limited.body["error"] != "rate_limited" || limited.header.Get("Retry-After") == "" {
		t.Errorf("limit per address: %s", limited.raw)
	}
	// Five attempts of one caller in a quarter of an hour.
	f.expect(t, 204, f.root, "POST", path+"/test", to("other@example.net"))
	f.expectError(t, 429, "rate_limited", f.root, "POST", path+"/test", to("third@example.net"))

	dump := f.auditDump(t)
	for _, want := range []string{`"action":"smtp.test","outcome":"success"`, `"action":"smtp.test","outcome":"failure"`,
		`"reason": "rate_limited"`, `"reason": "address_not_allowed"`, `"reason": "not_configured"`} {
		if !strings.Contains(dump, want) {
			t.Errorf("no event with %s", want)
		}
	}
	if strings.Contains(dump, smtpPassword) || strings.Contains(dump, "@example.net") {
		t.Error("an event holds the password or a recipient")
	}
}

func TestSMTPSettingsOfTheFileAreLocked(t *testing.T) {
	f := newFixture(t)
	file, err := declarative.Parse([]byte("version: 1\ntenants:\n  - id: filed\n    name: Filed\n    smtp: {host: smtp.example.com, from: a@example.com}\n"), declarative.Env{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := declarative.Apply(ctx, f.pool, file, f.mail, f.idps, nil, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	const path = "/tenants/filed/smtp"
	if r := f.expect(t, 200, f.system, "GET", path, nil); r.body["locked"] != true {
		t.Errorf("not locked: %s", r.raw)
	}
	f.expectError(t, 409, "managed_by_configuration", f.system, "PUT", path, smtpSettings("smtp.example.com", 587))
	f.expectError(t, 409, "managed_by_configuration", f.system, "DELETE", path, nil)
}
