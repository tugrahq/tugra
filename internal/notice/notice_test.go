package notice_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	netmail "net/mail"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/dbtest"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
	"github.com/tugrahq/tugra/internal/notice"
)

var ctx = context.Background()

const smtpPassword = "smtp-password-that-must-not-leak"

var fixed = time.Date(2026, 12, 22, 14, 3, 9, 0, time.FixedZone("x", 3600))

type rig struct {
	pool     *pgxpool.Pool
	server   *mailtest.Server
	queue    *mail.Queue
	recorder *audit.Recorder
	notifier *notice.Notifier
	log      *bytes.Buffer
	ada, bob directory.User
}

// newRig has a tenant acme with two users, an SMTP server for the system realm
// and a recorder that tells the notifier of every event.
func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{log: &bytes.Buffer{}}
	logger := slog.New(slog.NewTextHandler(r.log, nil))
	var err error
	if r.pool, err = db.Open(ctx, dbtest.New(t), logger); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.pool.Close)
	if err := db.Migrate(ctx, r.pool); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateTenant(ctx, r.pool, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	box, err := encrypt.New([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	r.server = mailtest.Start(t, mailtest.Options{Password: smtpPassword})
	store := mail.NewStore(r.pool, box)
	system := mail.Settings{Host: mailtest.Host, Port: r.server.Port, Username: "mailer", Password: smtpPassword, From: "no-reply@example.com"}
	if err := store.Put(ctx, directory.SystemTenant, system, true); err != nil {
		t.Fatal(err)
	}
	r.queue = mail.NewQueue(mail.QueueOptions{
		Pool: r.pool, Store: store, Box: box, PublicURL: "https://id.example.com/auth", Logger: logger,
		Sender: mail.Sender{RootCAs: r.server.Roots, Resolve: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}},
	})
	r.recorder = audit.NewRecorder(r.pool, logger)
	r.notifier = notice.New(notice.Options{Pool: r.pool, Queue: r.queue, Logger: logger, Now: func() time.Time { return fixed }})
	r.recorder.Notify = r.notifier.Observe
	r.ada = r.user(t, "acme", "ada@example.net", "ada")
	r.bob = r.user(t, "acme", "bob@example.net", "bob")
	return r
}

func (r *rig) user(t *testing.T, tenant, email, username string) directory.User {
	t.Helper()
	u, err := directory.CreateUser(ctx, r.pool, tenant, directory.NewUser{Profile: directory.Profile{Email: email, Username: username}})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// queued counts the messages that wait.
func (r *rig) queued(t *testing.T) int {
	t.Helper()
	var n int
	if err := r.pool.QueryRow(ctx, "SELECT count(*) FROM email_queue").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// sent delivers the queue and returns the messages.
func (r *rig) sent(t *testing.T) []mailtest.Message {
	t.Helper()
	if err := r.queue.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	return r.server.Messages()
}

// parts returns the decoded parts of a message by media type.
func parts(t *testing.T, data string) (netmail.Header, map[string]string) {
	t.Helper()
	m, err := netmail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	reader := multipart.NewReader(m.Body, params["boundary"])
	for {
		p, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return m.Header, out
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(p)
		media, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		out[media] = string(body)
	}
}

func self(tenant string, u directory.User, action string) audit.Event {
	return audit.Event{
		Tenant: tenant, Action: action, Outcome: audit.Success,
		Actor:  audit.Actor{Type: audit.User, ID: u.Subject(), Realm: tenant},
		Target: audit.Target{Type: "user", ID: u.Subject()},
	}
}

func byAdmin(tenant string, admin, u directory.User, action string) audit.Event {
	e := self(tenant, u, action)
	e.Actor = audit.Actor{Type: audit.User, ID: admin.Subject(), Realm: tenant}
	return e
}

var linkLike = regexp.MustCompile(`(?i)https?://|<a[ >]|href|www\.|token=|/t/acme`)

func TestEveryChangeQueuesOneNoticeWithoutALink(t *testing.T) {
	for _, tc := range []struct {
		name  string
		event func(r *rig) audit.Event
		says  string
	}{
		{"password change", func(r *rig) audit.Event { return self("acme", r.ada, "user.password_change") }, "password was changed"},
		{"password reset by link", func(r *rig) audit.Event { return self("acme", r.ada, "user.password_reset") }, "password was reset"},
		{"password set by an administrator", func(r *rig) audit.Event { return byAdmin("acme", r.bob, r.ada, "user.password_set") }, "An administrator set a new password"},
		{"second factor added", func(r *rig) audit.Event { return self("acme", r.ada, "user.mfa_enroll") }, "second factor was added"},
		{"second factor removed", func(r *rig) audit.Event { return self("acme", r.ada, "user.mfa_remove") }, "second factor was removed"},
		{"second factor reset by an administrator", func(r *rig) audit.Event { return byAdmin("acme", r.bob, r.ada, "user.mfa_reset") }, "second factor was reset by an administrator"},
		{"passkey added", func(r *rig) audit.Event {
			e := self("acme", r.ada, "passkey.register")
			e.Target = audit.Target{Type: "passkey", ID: "5b6cf5b6-0a8c-4b0e-8c0c-0c7f3f6b9d11"}
			return e
		}, "passkey was added"},
		{"passkey removed by the user", func(r *rig) audit.Event {
			e := self("acme", r.ada, "passkey.remove")
			e.Target = audit.Target{Type: "passkey", ID: "5b6cf5b6-0a8c-4b0e-8c0c-0c7f3f6b9d11"}
			e.Details = map[string]any{"self": true}
			return e
		}, "passkey was removed"},
		{"sessions ended by someone else", func(r *rig) audit.Event {
			e := byAdmin("acme", r.bob, r.ada, "session.end")
			e.Target.Type, e.Details = "user", map[string]any{"via": "management", "user": r.ada.Subject()}
			return e
		}, "All your sessions were ended by someone else"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.recorder.Record(ctx, tc.event(r))
			if r.queued(t) != 1 {
				t.Fatalf("%d queued", r.queued(t))
			}
			got := r.sent(t)
			if len(got) != 1 || got[0].To != "ada@example.net" {
				t.Fatalf("%+v", got)
			}
			header, body := parts(t, got[0].Data)
			for media, text := range body {
				if !strings.Contains(text, tc.says) || !strings.Contains(text, "2026-12-22 13:03 UTC") ||
					!strings.Contains(text, "not you") || !strings.Contains(text, "administrator") {
					t.Errorf("%s: %s", media, text)
				}
				if m := linkLike.FindString(text); m != "" {
					t.Errorf("%s has a link-like %q: %s", media, m, text)
				}
			}
			if header.Get("Subject") == "" || len(body) != 2 {
				t.Errorf("%v %v", header, body)
			}
			// The same change is not told twice.
			if again := r.sent(t); len(again) != 1 || r.queued(t) != 0 {
				t.Errorf("sent %d, queued %d", len(again), r.queued(t))
			}
		})
	}
}

func TestOnlyWhatWorkedIsTold(t *testing.T) {
	r := newRig(t)
	for _, outcome := range []string{audit.Failure, audit.Denied} {
		for _, action := range []string{"user.password_change", "user.password_set", "user.mfa_enroll", "user.mfa_remove", "user.mfa_reset", "session.end"} {
			e := self("acme", r.ada, action)
			e.Outcome = outcome
			r.recorder.Record(ctx, e)
		}
	}
	// Other events are not notices.
	for _, action := range []string{"user.sign_in", "user.mfa_verify", "user.password_reset_request", "user.update", "session.reuse_detect", "user.email_verify"} {
		r.recorder.Record(ctx, self("acme", r.ada, action))
	}
	// One session of the user, and one that the user ended, are not all of them.
	one := byAdmin("acme", r.bob, r.ada, "session.end")
	one.Target.Type = "session"
	r.recorder.Record(ctx, one)
	own := self("acme", r.ada, "session.end")
	own.Target.Type = "user"
	r.recorder.Record(ctx, own)
	if n := r.queued(t); n != 0 {
		t.Errorf("%d queued", n)
	}
}

func TestTheTenantCanSwitchNoticesOff(t *testing.T) {
	r := newRig(t)
	if on, err := directory.SecurityNoticesOn(ctx, r.pool, "acme"); err != nil || !on {
		t.Fatalf("default %v %v", on, err)
	}
	s := directory.DefaultSettings
	s.SecurityNotices = directory.NoticesOff
	if err := directory.UpdateSettings(ctx, r.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	r.recorder.Record(ctx, self("acme", r.ada, "user.password_change"))
	r.notifier.EmailChanged(ctx, "acme", r.ada.ID, "old@example.net")
	if n := r.queued(t); n != 0 {
		t.Fatalf("%d queued while off", n)
	}
	// Another tenant is not affected.
	if err := directory.CreateTenant(ctx, r.pool, "globex", "Globex"); err != nil {
		t.Fatal(err)
	}
	eve := r.user(t, "globex", "eve@example.net", "eve")
	r.recorder.Record(ctx, self("globex", eve, "user.password_change"))
	if n := r.queued(t); n != 1 {
		t.Errorf("%d queued for the other tenant", n)
	}
	// On again, and a request that leaves the value out keeps the current one.
	s.SecurityNotices = directory.NoticesOn
	if err := directory.UpdateSettings(ctx, r.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	s.SecurityNotices = ""
	if err := directory.UpdateSettings(ctx, r.pool, "acme", s); err != nil {
		t.Fatal(err)
	}
	if on, _ := directory.SecurityNoticesOn(ctx, r.pool, "acme"); !on {
		t.Error("an empty value changed the setting")
	}
	s.SecurityNotices = "maybe"
	if err := directory.UpdateSettings(ctx, r.pool, "acme", s); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("%v", err)
	}
}

func TestWithoutSMTPNothingIsQueuedAndNothingFails(t *testing.T) {
	r := newRig(t)
	if _, err := r.pool.Exec(ctx, "DELETE FROM smtp_settings"); err != nil {
		t.Fatal(err)
	}
	r.recorder.Record(ctx, self("acme", r.ada, "user.password_change"))
	r.notifier.EmailChanged(ctx, "acme", r.ada.ID, "old@example.net")
	if n := r.queued(t); n != 0 {
		t.Errorf("%d queued", n)
	}
	if strings.Contains(r.log.String(), "level=ERROR") || strings.Contains(r.log.String(), "level=WARN") {
		t.Errorf("a tenant without SMTP is not an error: %s", r.log)
	}
}

type brokenQueue struct{ calls int }

func (q *brokenQueue) Enqueue(context.Context, mail.Email) error {
	q.calls++
	return errors.New("the queue is broken")
}

func TestAFailingQueueIsLoggedAndNothingElse(t *testing.T) {
	r := newRig(t)
	q := &brokenQueue{}
	logger := slog.New(slog.NewTextHandler(r.log, nil))
	n := notice.New(notice.Options{Pool: r.pool, Queue: q, Logger: logger})
	r.recorder.Notify = n.Observe
	r.recorder.Record(ctx, self("acme", r.ada, "user.password_change"))
	n.EmailChanged(ctx, "acme", r.ada.ID, "old@example.net")
	if q.calls != 2 {
		t.Fatalf("%d calls", q.calls)
	}
	logs := r.log.String()
	if strings.Count(logs, "cannot queue a security notice") != 2 || strings.Contains(logs, "example.net") || strings.Contains(logs, "ada@") {
		t.Errorf("the log has the address or lacks the error: %s", logs)
	}
	// The event is stored all the same.
	events, err := audit.List(ctx, r.pool, "acme", 0, 10)
	if err != nil || len(events) != 1 || events[0].Action != "user.password_change" {
		t.Errorf("%v %+v", err, events)
	}
	// A nil notifier does nothing, so that a test or a tool can leave it out.
	var none *notice.Notifier
	none.Observe(ctx, self("acme", r.ada, "user.password_change"))
	none.EmailChanged(ctx, "acme", r.ada.ID, "old@example.net")
}

func TestUsersWhoCannotGetEmailGetNoNotice(t *testing.T) {
	r := newRig(t)
	if err := directory.SetState(ctx, r.pool, "acme", r.ada.ID, "suspended"); err != nil {
		t.Fatal(err)
	}
	r.recorder.Record(ctx, self("acme", r.ada, "user.mfa_reset"))
	// A subject that is not a user of the tenant, such as a client.
	e := self("acme", r.ada, "user.mfa_enroll")
	e.Actor.ID, e.Target.ID = "not-a-uuid", "not-a-uuid"
	r.recorder.Record(ctx, e)
	e.Actor.ID, e.Target = "00000000-0000-0000-0000-000000000000", audit.Target{}
	r.recorder.Record(ctx, e)
	if n := r.queued(t); n != 0 {
		t.Errorf("%d queued", n)
	}
}

func TestTheNoticeOfAnEmailChangeGoesToTheOldAddress(t *testing.T) {
	r := newRig(t)
	if _, err := directory.UpdateUser(ctx, r.pool, "acme", r.ada.ID, directory.Profile{Email: "ada@new.example.net", Username: "ada"}); err != nil {
		t.Fatal(err)
	}
	r.notifier.EmailChanged(ctx, "acme", r.ada.ID, "ada@example.net")
	got := r.sent(t)
	if len(got) != 1 || got[0].To != "ada@example.net" {
		t.Fatalf("%+v", got)
	}
	_, body := parts(t, got[0].Data)
	for media, text := range body {
		if !strings.Contains(text, "email address of your account was changed") || strings.Contains(text, "new.example.net") || linkLike.MatchString(text) {
			t.Errorf("%s: %s", media, text)
		}
	}
	// A bad old address is nobody to tell.
	r.notifier.EmailChanged(ctx, "acme", r.ada.ID, "")
	r.notifier.EmailChanged(ctx, "acme", r.ada.ID, "not an address")
	if n := r.queued(t); n != 0 {
		t.Errorf("%d queued", n)
	}
}

func TestAnAddressOfTheUserIsNotChangedByTheOverride(t *testing.T) {
	r := newRig(t)
	if err := r.queue.Enqueue(ctx, mail.Email{
		Tenant: "acme", User: r.ada.ID, Kind: "test", TTL: time.Hour, Address: "other@example.net",
		Content: mail.Content{Subject: i18n.M("mail.test.subject"), Paragraphs: []i18n.Msg{i18n.M("mail.test.body")}},
	}); err != nil {
		t.Fatal(err)
	}
	got := r.sent(t)
	if len(got) != 1 || got[0].To != "other@example.net" {
		t.Fatalf("%+v", got)
	}
	_, body := parts(t, got[0].Data)
	if linkLike.MatchString(body["text/plain"]) || linkLike.MatchString(body["text/html"]) {
		t.Errorf("a message without a path has a link: %v", body)
	}
	for _, bad := range []mail.Email{
		{Tenant: "acme", User: r.ada.ID, Kind: "test", TTL: time.Hour, Address: "a b@example.net", Content: mail.Content{Subject: i18n.M("mail.test.subject")}},
	} {
		if err := r.queue.Enqueue(ctx, bad); !errors.Is(err, mail.ErrNoRecipient) {
			t.Errorf("%v", err)
		}
	}
	if err := r.queue.Enqueue(ctx, mail.Email{Tenant: "acme", User: r.ada.ID, Kind: "test", TTL: time.Hour,
		Content: mail.Content{Subject: i18n.M("mail.test.subject"), Path: "/x"}}); err == nil {
		t.Error("a link without a label was queued")
	}
}

func TestAnAdministratorRemovingAPasskeyIsNotATwoWayNotice(t *testing.T) {
	r := newRig(t)
	e := byAdmin("acme", r.bob, r.ada, "passkey.remove")
	e.Target = audit.Target{Type: "passkey", ID: "5b6cf5b6-0a8c-4b0e-8c0c-0c7f3f6b9d11"}
	e.Details = map[string]any{"user": r.ada.Subject()}
	r.recorder.Record(ctx, e)
	if r.queued(t) != 0 {
		t.Errorf("%d queued: the administrator would be told as the user", r.queued(t))
	}
}
