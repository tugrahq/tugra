package mail_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net"
	netmail "net/mail"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/mail/mailtest"
)

const linkToken = "token-that-must-stay-sealed"

// outcomes counts what the queue reports.
type outcomes struct {
	mu sync.Mutex
	n  map[string]int
}

func (o *outcomes) add(outcome string, n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.n == nil {
		o.n = map[string]int{}
	}
	o.n[outcome] += n
}

func (o *outcomes) get(outcome string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.n[outcome]
}

type rig struct {
	pool   *pgxpool.Pool
	store  *mail.Store
	server *mailtest.Server
	queue  *mail.Queue
	seen   *outcomes
	log    *bytes.Buffer
}

func (r *rig) newQueue(t *testing.T, fills ...byte) *mail.Queue {
	t.Helper()
	b := box(t, fills...)
	return mail.NewQueue(mail.QueueOptions{
		Pool: r.pool, Store: mail.NewStore(r.pool, b), Box: b,
		Sender:    mail.Sender{RootCAs: r.server.Roots, Resolve: resolve("127.0.0.1")},
		PublicURL: "https://id.example.com/auth", Logger: slog.New(slog.NewTextHandler(r.log, nil)), Observe: r.seen.add,
	})
}

func newRig(t *testing.T, options mailtest.Options) *rig {
	t.Helper()
	options.Password = password
	r := &rig{pool: newPool(t), server: mailtest.Start(t, options), seen: &outcomes{}, log: &bytes.Buffer{}}
	r.store = mail.NewStore(r.pool, box(t, 0))
	system := settings(mailtest.Host)
	system.Port, system.FromName = r.server.Port, "Acme Mail"
	if err := r.store.Put(ctx, directory.SystemTenant, system, true); err != nil {
		t.Fatal(err)
	}
	r.queue = r.newQueue(t, 0)
	return r
}

func (r *rig) user(t *testing.T, tenant, email string) pgtype.UUID {
	t.Helper()
	u, err := directory.CreateUser(ctx, r.pool, tenant, directory.NewUser{Profile: directory.Profile{Email: email, Username: "u" + strings.ReplaceAll(email[:strings.Index(email, "@")], "-", "")}})
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func email(tenant string, user pgtype.UUID) mail.Email {
	return mail.Email{
		Tenant: tenant, User: user, Kind: "test", TTL: time.Hour,
		Content: mail.Content{
			Subject: i18n.M("mail.reset.subject"), Paragraphs: []i18n.Msg{i18n.M("mail.reset.body")},
			Action: i18n.M("mail.reset.action"), Path: "/t/acme/reset", Query: url.Values{"token": {linkToken}},
			Footnote: i18n.M("mail.reset.footnote"),
		},
	}
}

func (r *rig) enqueue(t *testing.T, e mail.Email) {
	t.Helper()
	if err := r.queue.Enqueue(ctx, e); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) deliver(t *testing.T, q *mail.Queue) {
	t.Helper()
	if err := q.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) queued(t *testing.T) int {
	t.Helper()
	var n int
	if err := r.pool.QueryRow(ctx, "SELECT count(*) FROM email_queue").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (r *rig) exec(t *testing.T, sql string) {
	t.Helper()
	if _, err := r.pool.Exec(ctx, sql); err != nil {
		t.Fatal(err)
	}
}

// parts returns the decoded parts of a message by media type.
func parts(t *testing.T, data string) (netmail.Header, map[string]string) {
	t.Helper()
	m, err := netmail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	kind, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/alternative" {
		t.Fatalf("content type %q %v", kind, err)
	}
	out := map[string]string{}
	reader := multipart.NewReader(m.Body, params["boundary"])
	for {
		p, err := reader.NextPart() // decodes quoted-printable
		if errors.Is(err, io.EOF) {
			return m.Header, out
		}
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(p)
		if err != nil {
			t.Fatal(err)
		}
		media, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		out[media] = string(body)
	}
}

func TestQueuedEmailIsSentWithTextAndHTML(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	user := r.user(t, "acme", "ada@example.net")
	r.exec(t, `UPDATE tenants SET page_title = '<b>Acme & "Co"</b>' WHERE id = 'acme'`)
	r.enqueue(t, email("acme", user))
	if len(r.server.Messages()) != 0 || r.queued(t) != 1 {
		t.Fatal("the message was not only queued")
	}

	var payload []byte
	if err := r.pool.QueryRow(ctx, "SELECT payload FROM email_queue").Scan(&payload); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{linkToken, "ada@example.net", "password"} {
		if bytes.Contains(payload, []byte(secret)) {
			t.Errorf("the stored payload holds %q", secret)
		}
	}

	// A new process delivers what an old one queued.
	r.deliver(t, r.newQueue(t, 0))
	got := r.server.Messages()
	if len(got) != 1 || got[0].To != "ada@example.net" {
		t.Fatalf("%+v", got)
	}
	header, body := parts(t, got[0].Data)
	if header.Get("Subject") != "Reset your password" || !strings.Contains(header.Get("From"), `"Acme Mail"`) {
		t.Errorf("headers %v", header)
	}
	link := "https://id.example.com/auth/t/acme/reset?token=" + linkToken
	for media, want := range map[string]string{"text/plain": link, "text/html": `href="` + link + `"`} {
		if !strings.Contains(body[media], want) {
			t.Errorf("%s without %q: %s", media, want, body[media])
		}
	}
	if html := body["text/html"]; strings.Contains(html, "<b>") || !strings.Contains(html, "&lt;b&gt;Acme &amp; ") {
		t.Errorf("the brand is not escaped: %s", html)
	}
	if r.queued(t) != 0 || r.seen.get(mail.OutcomeSent) != 1 {
		t.Errorf("%d queued, %d sent", r.queued(t), r.seen.get(mail.OutcomeSent))
	}
}

func TestEnqueueRefuses(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	ada := r.user(t, "acme", "ada@example.net")
	other := r.user(t, "globex", "bob@example.net")
	suspended := r.user(t, "acme", "sue@example.net")
	if err := directory.SetState(ctx, r.pool, "acme", suspended, "suspended"); err != nil {
		t.Fatal(err)
	}
	noEmail, err := directory.CreateUser(ctx, r.pool, "acme", directory.NewUser{Profile: directory.Profile{Username: "nomail"}})
	if err != nil {
		t.Fatal(err)
	}
	for name, user := range map[string]pgtype.UUID{
		"another tenant": other, "suspended": suspended, "without an address": noEmail.ID, "unknown": {Valid: true},
	} {
		if err := r.queue.Enqueue(ctx, email("acme", user)); !errors.Is(err, mail.ErrNoRecipient) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*mail.Email){
		"a subject with a line break": func(e *mail.Email) {
			e.Content.Subject = i18n.M("mail.enrol.code", "code", "Hi\r\nBcc: eve@example.net")
		},
		"no subject":             func(e *mail.Email) { e.Content.Subject = nil },
		"a link to another host": func(e *mail.Email) { e.Content.Path = "@evil.example/reset" },
		"no lifetime":            func(e *mail.Email) { e.TTL = 0 },
		"no kind":                func(e *mail.Email) { e.Kind = "" },
	} {
		e := email("acme", ada)
		change(&e)
		if err := r.queue.Enqueue(ctx, e); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := r.store.Delete(ctx, directory.SystemTenant); err != nil {
		t.Fatal(err)
	}
	if err := r.queue.Enqueue(ctx, email("acme", ada)); !errors.Is(err, mail.ErrNotConfigured) {
		t.Errorf("without settings: %v", err)
	}
	if r.queued(t) != 0 {
		t.Errorf("%d queued", r.queued(t))
	}
}

func TestFailedDeliveryIsRetriedAFewTimes(t *testing.T) {
	r := newRig(t, mailtest.Options{Reject: "no such mailbox ada@example.net"})
	r.enqueue(t, email("acme", r.user(t, "acme", "ada@example.net")))

	r.deliver(t, r.queue)
	r.deliver(t, r.queue) // not due again yet
	if r.server.Connections() != 1 || r.queued(t) != 1 || r.seen.get(mail.OutcomeRetried) != 1 {
		t.Fatalf("%d connections, %d queued, %d retried", r.server.Connections(), r.queued(t), r.seen.get(mail.OutcomeRetried))
	}
	for range 10 {
		r.exec(t, "UPDATE email_queue SET next_attempt_at = now()")
		r.deliver(t, r.queue)
	}
	if r.server.Connections() != 6 || r.queued(t) != 0 || r.seen.get(mail.OutcomeFailed) != 1 || r.seen.get(mail.OutcomeRetried) != 5 {
		t.Errorf("%d attempts, %d queued, %d failed, %d retried", r.server.Connections(), r.queued(t),
			r.seen.get(mail.OutcomeFailed), r.seen.get(mail.OutcomeRetried))
	}
	logged := r.log.String()
	if !strings.Contains(logged, mail.ReasonRejected) {
		t.Errorf("the reason is not logged: %s", logged)
	}
	for _, secret := range []string{"ada@", linkToken, "new password", "Reset your", "mailbox", password} {
		if strings.Contains(logged, secret) {
			t.Errorf("the log holds %q: %s", secret, logged)
		}
	}
}

func TestReplicasSendAnEmailOnce(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	user := r.user(t, "acme", "ada@example.net")
	for range 10 {
		r.enqueue(t, email("acme", user))
	}
	var wg sync.WaitGroup
	for range 4 {
		q := r.newQueue(t, 0)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := q.DeliverDue(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := len(r.server.Messages()); n != 10 {
		t.Errorf("%d messages", n)
	}
}

func TestRunDeliversAndStops(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	running, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { r.queue.Run(running); close(done) }()
	r.enqueue(t, email("acme", r.user(t, "acme", "ada@example.net")))
	deadline := time.After(10 * time.Second)
	for len(r.server.Messages()) == 0 {
		select {
		case <-deadline:
			t.Fatal("not sent")
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestQueuedEmailsArePurged(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	ada := r.user(t, "acme", "ada@example.net")
	bob := r.user(t, "acme", "bob@example.net")

	// Changing the address, suspending and deleting drop what is queued.
	for name, change := range map[string]func(pgtype.UUID) error{
		"a new address": func(u pgtype.UUID) error {
			_, err := directory.UpdateUser(ctx, r.pool, "acme", u, directory.Profile{Username: "moved", Email: "new@example.net"})
			return err
		},
		"suspended": func(u pgtype.UUID) error { return directory.SetState(ctx, r.pool, "acme", u, "suspended") },
		"deleted":   func(u pgtype.UUID) error { return directory.SetState(ctx, r.pool, "acme", u, "deleted") },
	} {
		user := r.user(t, "acme", strings.ReplaceAll(name, " ", "-")+"@example.net")
		r.enqueue(t, email("acme", user))
		r.enqueue(t, email("acme", bob))
		if err := change(user); err != nil {
			t.Fatal(err)
		}
		if n := r.queued(t); n != 1 {
			t.Errorf("%s: %d queued", name, n)
		}
		r.exec(t, "DELETE FROM email_queue")
	}

	// A replica of the previous release deletes a user without the queue.
	r.enqueue(t, email("acme", ada))
	r.exec(t, "UPDATE users SET state = 'deleted', email = NULL, username = NULL WHERE email = 'ada@example.net'")
	r.enqueue(t, email("acme", bob))
	if err := r.queue.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if n := r.queued(t); n != 1 {
		t.Errorf("deleted user: %d queued", n)
	}

	r.exec(t, "UPDATE email_queue SET expires_at = now()")
	r.deliver(t, r.queue)
	if len(r.server.Messages()) != 0 {
		t.Error("an expired message was sent")
	}
	if err := r.queue.Purge(ctx); err != nil {
		t.Fatal(err)
	}
	if r.queued(t) != 0 || r.seen.get(mail.OutcomeExpired) != 1 {
		t.Errorf("%d queued, %d expired", r.queued(t), r.seen.get(mail.OutcomeExpired))
	}
}

func TestQueuedPayloadsAreRotated(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	r.enqueue(t, email("acme", r.user(t, "acme", "ada@example.net")))

	rotated := r.newQueue(t, 1, 0)
	if n, err := rotated.Pending(ctx); err != nil || n != 1 {
		t.Fatalf("pending %d %v", n, err)
	}
	if n, err := rotated.Reencrypt(ctx); err != nil || n != 1 {
		t.Fatalf("moved %d %v", n, err)
	}
	if n, err := rotated.Pending(ctx); err != nil || n != 0 {
		t.Fatalf("pending %d %v", n, err)
	}
	// The old key is gone, for the payload and for the password.
	if _, err := mail.NewStore(r.pool, box(t, 1, 0)).Reencrypt(ctx); err != nil {
		t.Fatal(err)
	}
	r.deliver(t, r.newQueue(t, 1))
	if len(r.server.Messages()) != 1 {
		t.Errorf("not sent: %s", r.log)
	}
}

// A payload is bound to its row, so it cannot be moved to another one.
func TestPayloadIsBoundToItsRow(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	r.enqueue(t, email("acme", r.user(t, "acme", "ada@example.net")))
	r.exec(t, "UPDATE email_queue SET id = 'moved'")
	r.deliver(t, r.queue)
	if len(r.server.Messages()) != 0 || r.seen.get(mail.OutcomeRetried) != 1 {
		t.Errorf("%d sent", len(r.server.Messages()))
	}
}

// A payload of a key that is gone is reported and left until it expires.
func TestPayloadWithoutItsKeyIsReported(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	r.enqueue(t, email("acme", r.user(t, "acme", "ada@example.net")))
	moved, err := r.newQueue(t, 1).Reencrypt(ctx)
	if moved != 0 || err == nil || strings.Contains(err.Error(), "ada@") {
		t.Errorf("moved %d, %v", moved, err)
	}
	if r.queued(t) != 1 {
		t.Error("the row is gone")
	}
}

func TestQueueReportsDatabaseFailures(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	ada := r.user(t, "acme", "ada@example.net")
	q := mail.NewQueue(mail.QueueOptions{Pool: r.pool, Store: r.store, Box: box(t, 0), PublicURL: "https://id.example.com", Logger: slog.New(slog.NewTextHandler(r.log, nil))})

	r.exec(t, "ALTER TABLE email_queue RENAME TO email_queue_gone")
	if err := q.Enqueue(ctx, email("acme", ada)); err == nil {
		t.Error("enqueue")
	}
	if err := q.DeliverDue(ctx); err == nil {
		t.Error("deliver")
	}
	if err := q.Purge(ctx); err == nil {
		t.Error("purge")
	}
	if _, err := q.Reencrypt(ctx); err == nil {
		t.Error("reencrypt")
	}
	if _, err := q.Pending(ctx); err == nil {
		t.Error("pending")
	}

	// Run logs the failure and goes on until it is stopped.
	running, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	q.Run(running)
	if !strings.Contains(r.log.String(), "email queue failed") {
		t.Errorf("log: %s", r.log)
	}
}

// A tenant whose server does not answer holds only a part of the workers.
func TestASilentServerDoesNotHoldUpOtherTenants(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	own := settings(mailtest.Host)
	own.Port = silent.Addr().(*net.TCPAddr).Port
	if err := r.store.Put(ctx, "acme", own, true); err != nil {
		t.Fatal(err)
	}
	slow := r.user(t, "acme", "ada@acme.com")
	for range 8 {
		r.enqueue(t, email("acme", slow))
	}
	r.enqueue(t, email("globex", r.user(t, "globex", "grace@globex.com")))

	running, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); r.queue.Run(running) }()
	// Closing the listener first ends the sends that wait on it.
	defer func() { _ = silent.Close(); stop(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); len(r.server.Messages()) == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the message of another tenant was not sent")
		}
	}
}

func TestAMessageIsInTheLanguageOfTheUserOrOfTheTenant(t *testing.T) {
	r := newRig(t, mailtest.Options{})
	ada := r.user(t, "acme", "ada@example.net")
	for _, c := range []struct{ tenant, user, want string }{
		{"en", "", "Reset your password"},
		{"tr", "", "Parolanızı sıfırlayın"},
		{"tr", "en", "Reset your password"},
		{"en", "tr", "Parolanızı sıfırlayın"},
	} {
		r.exec(t, "UPDATE tenants SET default_locale = '"+c.tenant+"'")
		r.exec(t, "UPDATE users SET locale = '"+c.user+"'")
		sent := len(r.server.Messages())
		r.enqueue(t, email("acme", ada))
		r.deliver(t, r.queue)
		got := r.server.Messages()
		if len(got) != sent+1 {
			t.Fatalf("%d messages", len(got))
		}
		header, _ := parts(t, got[sent].Data)
		subject, err := new(mime.WordDecoder).DecodeHeader(header.Get("Subject"))
		if err != nil || subject != c.want {
			t.Errorf("tenant %q, user %q: subject %q, %v", c.tenant, c.user, subject, err)
		}
	}
}
