package mail_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"mime/quotedprintable"
	"net/netip"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
)

var ctx = context.Background()

const password = "smtp-password-that-must-not-leak"

func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := db.Open(ctx, dbtest.New(t), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"acme", "globex"} {
		if err := directory.CreateTenant(ctx, pool, id, id); err != nil {
			t.Fatal(err)
		}
	}
	return pool
}

func box(t *testing.T, fills ...byte) *encrypt.Box {
	t.Helper()
	keys := make([][]byte, len(fills))
	for i, f := range fills {
		keys[i] = []byte(strings.Repeat(string(rune('a'+f)), 32))
	}
	b, err := encrypt.New(keys[0], keys[1:]...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func settings(host string) mail.Settings {
	return mail.Settings{Host: host, Username: "mailer", Password: password, From: "no-reply@example.com"}
}

func TestAddresses(t *testing.T) {
	for _, ok := range []string{"a@example.com", "first.last+tag@sub.example.co"} {
		if !mail.ValidAddress(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "a", "a@", "@example.com", "a@@example.com", "a@b@example.com", "a b@example.com",
		"Ada <a@example.com>", "a@example.com\r\nBcc: x@example.com", "a@example.com\n", "a\r@example.com", "a@exam ple.com",
		`"a"@example.com`, "a@example.com,b@example.com", "ä@example.com", strings.Repeat("a", 250) + "@example.com"} {
		if mail.ValidAddress(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPublicAddresses(t *testing.T) {
	for _, ok := range []string{"93.184.216.34", "8.8.8.8", "2606:4700::1111"} {
		if !mail.Public(netip.MustParseAddr(ok)) {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.100.100.200", "0.0.0.0",
		"224.0.0.1", "255.255.255.255", "198.18.0.1", "192.0.0.1", "::", "::1", "fe80::1", "fc00::1", "fec0::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:7f00:1::1", "2001::1", "2001:db8::1", "::127.0.0.1"} {
		if mail.Public(netip.MustParseAddr(bad)) {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestSettingsAreChecked(t *testing.T) {
	pool := newPool(t)
	store := mail.NewStore(pool, box(t, 0))
	for name, change := range map[string]func(*mail.Settings){
		"no host":           func(s *mail.Settings) { s.Host = "" },
		"host with port":    func(s *mail.Settings) { s.Host = "example.com:25" },
		"host with path":    func(s *mail.Settings) { s.Host = "example.com/x" },
		"host with newline": func(s *mail.Settings) { s.Host = "example.com\r\n" },
		"port":              func(s *mail.Settings) { s.Port = 70000 },
		"cleartext":         func(s *mail.Settings) { s.Security = "none" },
		"no password":       func(s *mail.Settings) { s.Password = "" },
		"password alone":    func(s *mail.Settings) { s.Username = "" },
		"from":              func(s *mail.Settings) { s.From = "a@example.com\r\nBcc: b@example.com" },
		"from name":         func(s *mail.Settings) { s.FromName = "a\r\nBcc: b@example.com" },
		"tenant domains":    func(s *mail.Settings) { s.AllowedSenderDomains = []string{"example.com"} },
	} {
		s := settings("smtp.example.com")
		change(&s)
		err := store.Put(ctx, "acme", s, true)
		if !errors.Is(err, directory.ErrInvalid) || strings.Contains(err.Error(), password) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestInternalHostsNeedTrust(t *testing.T) {
	pool := newPool(t)
	store := mail.NewStore(pool, box(t, 0))
	for _, host := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "localhost", "LOCALHOST.", "mail.localhost"} {
		if err := store.Put(ctx, "acme", settings(host), false); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s for a tenant administrator: %v", host, err)
		}
		if err := store.Put(ctx, "acme", settings(host), true); err != nil {
			t.Errorf("%s for a system administrator: %v", host, err)
		}
	}
}

func TestTenantOverridesSystem(t *testing.T) {
	pool := newPool(t)
	store := mail.NewStore(pool, box(t, 0))
	if _, err := store.Effective(ctx, "acme"); !errors.Is(err, mail.ErrNotConfigured) {
		t.Fatalf("without settings: %v", err)
	}
	if err := store.Put(ctx, directory.SystemTenant, settings("system.example.com"), true); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(ctx, "acme", settings("acme.example.com"), false); err != nil {
		t.Fatal(err)
	}
	for tenant, host := range map[string]string{"acme": "acme.example.com", "globex": "system.example.com"} {
		got, err := store.Effective(ctx, tenant)
		if err != nil || got.Host != host || got.Password != password || got.Port != 587 || got.Security != mail.STARTTLS {
			t.Errorf("%s: %+v, %v", tenant, got.Host, err)
		}
	}
	if err := store.Delete(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Effective(ctx, "acme"); err != nil || got.Host != "system.example.com" {
		t.Errorf("after deleting: %+v, %v", got.Host, err)
	}
	if err := store.Delete(ctx, "acme"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("deleting twice: %v", err)
	}
}

func TestThePasswordIsKeptOnlyForTheSameServer(t *testing.T) {
	pool := newPool(t)
	store := mail.NewStore(pool, box(t, 0))
	if err := store.Put(ctx, "acme", settings("smtp.example.com"), false); err != nil {
		t.Fatal(err)
	}
	keep := settings("smtp.example.com")
	keep.Password, keep.FromName = "", "Acme"
	if err := store.Put(ctx, "acme", keep, false); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Effective(ctx, "acme"); err != nil || got.Password != password || got.FromName != "Acme" {
		t.Fatalf("not kept: %v", err)
	}
	// Anybody who may write the settings but does not know the password must not
	// be able to have it sent to another server.
	for name, change := range map[string]func(*mail.Settings){
		"host":     func(s *mail.Settings) { s.Host = "attacker.example.net" },
		"port":     func(s *mail.Settings) { s.Port = 2525 },
		"security": func(s *mail.Settings) { s.Security = mail.ImplicitTLS; s.Port = 587 },
		"username": func(s *mail.Settings) { s.Username = "other" },
	} {
		s := keep
		change(&s)
		if err := store.Put(ctx, "acme", s, false); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s changed: %v", name, err)
		}
	}
	keep.Username = ""
	if err := store.Put(ctx, "acme", keep, false); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Effective(ctx, "acme"); err != nil || got.Password != "" {
		t.Errorf("a password without a username stayed: %v", err)
	}
}

func TestSenderDomains(t *testing.T) {
	pool := newPool(t)
	store := mail.NewStore(pool, box(t, 0))
	other := settings("smtp.example.com")
	other.From = "boss@bank.example"
	if err := store.Put(ctx, "acme", other, false); err != nil {
		t.Fatalf("no domains set: %v", err)
	}
	system := settings("system.example.com")
	system.AllowedSenderDomains = []string{"Example.COM"}
	if err := store.Put(ctx, directory.SystemTenant, system, true); err != nil {
		t.Fatal(err)
	}
	// What was written before the list is refused when it is used.
	got, err := store.Effective(ctx, "acme")
	if err != nil || !got.SenderForbidden {
		t.Fatalf("SenderForbidden = %v, %v", got.SenderForbidden, err)
	}
	if err := store.Put(ctx, "acme", other, false); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("another domain: %v", err)
	}
	other.From = "boss@sub.example.com"
	if err := store.Put(ctx, "acme", other, false); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("a subdomain: %v", err)
	}
	if err := store.Put(ctx, "acme", settings("smtp.example.com"), false); err != nil {
		t.Errorf("an allowed domain: %v", err)
	}
	other.From = "boss@bank.example"
	if err := store.Put(ctx, "acme", other, true); err != nil {
		t.Errorf("a system administrator: %v", err)
	}
	if got, err := store.Effective(ctx, "acme"); err != nil || got.SenderForbidden {
		t.Errorf("trusted settings: %v %v", got.SenderForbidden, err)
	}
}

func TestPasswordIsEncryptedAndRotated(t *testing.T) {
	pool := newPool(t)
	old := mail.NewStore(pool, box(t, 0))
	if err := old.Put(ctx, "acme", settings("smtp.example.com"), false); err != nil {
		t.Fatal(err)
	}
	var row string
	if err := pool.QueryRow(ctx, "SELECT row_to_json(s)::text || encode(password, 'escape') FROM smtp_settings s").Scan(&row); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(row, password) {
		t.Fatal("the password is stored in clear")
	}
	rotated := mail.NewStore(pool, box(t, 1, 0))
	if n, err := rotated.Pending(ctx); err != nil || n != 1 {
		t.Fatalf("pending = %d, %v", n, err)
	}
	if n, err := rotated.Reencrypt(ctx); err != nil || n != 1 {
		t.Fatalf("moved %d, %v", n, err)
	}
	if n, err := rotated.Pending(ctx); err != nil || n != 0 {
		t.Fatalf("pending = %d, %v", n, err)
	}
	// The old key can go.
	got, err := mail.NewStore(pool, box(t, 1)).Effective(ctx, "acme")
	if err != nil || got.Password != password {
		t.Fatalf("cannot read it with the new key alone: %v", err)
	}
	// A value that no key reads stays, and is reported.
	lost := mail.NewStore(pool, box(t, 2))
	if n, err := lost.Reencrypt(ctx); err == nil || n != 0 || strings.Contains(err.Error(), password) {
		t.Errorf("moved %d, %v", n, err)
	}
}

func resolve(addrs ...string) func(context.Context, string) ([]netip.Addr, error) {
	return func(context.Context, string) ([]netip.Addr, error) {
		out := make([]netip.Addr, len(addrs))
		for i, a := range addrs {
			out[i] = netip.MustParseAddr(a)
		}
		return out, nil
	}
}

func effective(server *mailtest.Server, security string) mail.Effective {
	s := settings(mailtest.Host)
	s.Port, s.Security, s.FromName = server.Port, security, "Acme Überwachung"
	return mail.Effective{Settings: s, Trusted: true}
}

var message = mail.Message{To: "ada@example.net", Subject: "Test Üü", Text: "Hello.\n.hidden line\n"}

func TestSend(t *testing.T) {
	for _, security := range []string{mail.STARTTLS, mail.ImplicitTLS} {
		server := mailtest.Start(t, mailtest.Options{Implicit: security == mail.ImplicitTLS, Password: password})
		sender := mail.Sender{RootCAs: server.Roots, Resolve: resolve("127.0.0.1")}
		if err := sender.Send(ctx, effective(server, security), message); err != nil {
			t.Fatalf("%s: %v", security, err)
		}
		got := server.Messages()
		if len(got) != 1 || got[0].From != "no-reply@example.com" || got[0].To != message.To {
			t.Fatalf("%s: %+v", security, got)
		}
		head, body, ok := strings.Cut(got[0].Data, "\r\n\r\n")
		if !ok || !strings.Contains(head, "Subject: =?utf-8?") || !strings.Contains(head, "From: =?utf-8?") || !strings.Contains(head, "Message-ID: <") {
			t.Errorf("%s: headers %q", security, head)
		}
		text, err := io.ReadAll(quotedprintable.NewReader(strings.NewReader(body)))
		if err != nil || !strings.Contains(string(text), ".hidden line") {
			t.Errorf("%s: body %q %v", security, text, err)
		}
		if logins := server.Logins(); len(logins) != 1 || logins[0] != "mailer:"+password {
			t.Errorf("%s: %d logins", security, len(logins))
		}
	}
}

func reason(t *testing.T, err error) string {
	t.Helper()
	var sendErr *mail.SendError
	if !errors.As(err, &sendErr) {
		t.Fatalf("err = %v, want a SendError", err)
	}
	if strings.Contains(err.Error(), password) {
		t.Errorf("the error holds the password: %v", err)
	}
	return sendErr.Reason
}

func TestSendRefusesInternalAddresses(t *testing.T) {
	server := mailtest.Start(t, mailtest.Options{Password: password})
	for name, addrs := range map[string][]string{
		"loopback":           {"127.0.0.1"},
		"public and private": {"93.184.216.34", "10.0.0.1"},
		"mapped":             {"::ffff:127.0.0.1"},
	} {
		cfg := effective(server, mail.STARTTLS)
		cfg.Trusted = false
		err := mail.Sender{RootCAs: server.Roots, Resolve: resolve(addrs...)}.Send(ctx, cfg, message)
		if got := reason(t, err); got != mail.ReasonAddress {
			t.Errorf("%s: %s", name, got)
		}
	}
	if n := server.Connections(); n != 0 {
		t.Errorf("%d connections were made", n)
	}
}

func TestSendFailures(t *testing.T) {
	for name, c := range map[string]struct {
		options mailtest.Options
		change  func(*mail.Sender, *mail.Effective, *mail.Message)
		want    string
	}{
		"no STARTTLS": {options: mailtest.Options{NoSTARTTLS: true, Password: password}, want: mail.ReasonTLS},
		"unknown certificate": {options: mailtest.Options{Password: password},
			change: func(s *mail.Sender, _ *mail.Effective, _ *mail.Message) { s.RootCAs = nil }, want: mail.ReasonTLS},
		"other name": {options: mailtest.Options{Password: password},
			change: func(_ *mail.Sender, e *mail.Effective, _ *mail.Message) { e.Host = "other.tugra.test" }, want: mail.ReasonTLS},
		"wrong password": {options: mailtest.Options{Password: "another"}, want: mail.ReasonAuth},
		"no AUTH":        {options: mailtest.Options{}, want: mail.ReasonAuth},
		"rejected":       {options: mailtest.Options{Password: password, Reject: password}, want: mail.ReasonRejected},
		"recipient": {options: mailtest.Options{Password: password},
			change: func(_ *mail.Sender, _ *mail.Effective, m *mail.Message) { m.To = "a@example.com\r\nDATA" }, want: mail.ReasonRejected},
		"subject": {options: mailtest.Options{Password: password},
			change: func(_ *mail.Sender, _ *mail.Effective, m *mail.Message) { m.Subject = "a\r\nBcc: b@example.com" }, want: mail.ReasonRejected},
		"from name": {options: mailtest.Options{Password: password},
			change: func(_ *mail.Sender, e *mail.Effective, _ *mail.Message) { e.FromName = "a\nBcc: b@example.com" }, want: mail.ReasonRejected},
		"forbidden sender": {options: mailtest.Options{Password: password},
			change: func(_ *mail.Sender, e *mail.Effective, _ *mail.Message) { e.SenderForbidden = true }, want: mail.ReasonSender},
		"nothing listens": {options: mailtest.Options{},
			change: func(_ *mail.Sender, e *mail.Effective, _ *mail.Message) { e.Port = 1 }, want: mail.ReasonConnect},
	} {
		server := mailtest.Start(t, c.options)
		sender := mail.Sender{RootCAs: server.Roots, Resolve: resolve("127.0.0.1")}
		cfg, msg := effective(server, mail.STARTTLS), message
		if c.change != nil {
			c.change(&sender, &cfg, &msg)
		}
		if got := reason(t, sender.Send(ctx, cfg, msg)); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
		if len(server.Messages()) != 0 {
			t.Errorf("%s: a message was sent", name)
		}
	}
}

// What a server says is read up to a limit, before and under TLS.
func TestSendBoundsTheRepliesOfTheServer(t *testing.T) {
	for name, c := range map[string]struct {
		options  mailtest.Options
		security string
	}{
		"greeting":       {mailtest.Options{Padding: 1 << 20}, mail.STARTTLS},
		"after STARTTLS": {mailtest.Options{SecurePadding: 1 << 20}, mail.STARTTLS},
		"implicit TLS":   {mailtest.Options{Implicit: true, Padding: 1 << 20}, mail.ImplicitTLS},
	} {
		t.Run(name, func(t *testing.T) {
			c.options.Password = password
			server := mailtest.Start(t, c.options)
			sender := mail.Sender{RootCAs: server.Roots, Resolve: resolve("127.0.0.1")}
			err := sender.Send(ctx, effective(server, c.security), mail.Message{To: "ada@acme.com", Subject: "Hello", Text: "Hi"})
			if err == nil || len(server.Messages()) != 0 {
				t.Errorf("a megabyte of replies was read: %v", err)
			}
		})
	}
}
