// Package emailverify proves that a user can read the email that is sent to
// their address. It sends a link that works once and serves the page that the
// link opens.
package emailverify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/maillink"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// Path is the path of the page below the issuer of a tenant.
const Path = "/verify-email"

const (
	// purpose is the purpose of the one-time tokens.
	purpose = "email_verify"
	// TTL is how long a link works.
	TTL = 24 * time.Hour
)

// ErrAlreadyVerified reports that there is nothing to verify.
var ErrAlreadyVerified = errors.New("the email address is already verified")

// Options are what the flow needs. All of them are required.
type Options struct {
	Pool    *pgxpool.Pool
	SMTP    *mail.Store
	Queue   *mail.Queue
	Limiter *ratelimit.Limiter
	Audit   *audit.Recorder
	// PublicURL is TUGRA_PUBLIC_URL, where forms must come from.
	PublicURL string
	// CSRFKeys sign the token of the form. The first one signs, all of them are
	// accepted.
	CSRFKeys [][]byte
	Logger   *slog.Logger
}

// Service sends verification emails and serves the page of their links.
type Service struct {
	o      Options
	tokens *onetime.Store
	links  maillink.Links
	csrf   page.CSRF
}

// New returns a Service.
func New(o Options) (*Service, error) {
	links, err := maillink.New(o.PublicURL, "verify", Path)
	if err != nil {
		return nil, err
	}
	return &Service{o: o, tokens: onetime.New(o.Pool), links: links, csrf: page.NewCSRF(o.CSRFKeys...)}, nil
}

// Send queues a message with a new link to the address of the user. Older links
// stop working. It returns mail.ErrNoRecipient if the user cannot get email,
// ErrAlreadyVerified, mail.ErrNotConfigured or a *ratelimit.LimitedError.
func (s *Service) Send(ctx context.Context, tenant string, user directory.User) error {
	switch {
	case tenant == directory.SystemTenant:
		return fmt.Errorf("%w: the system realm has no email flows", directory.ErrInvalid)
	case user.Email == "" || (user.State != "active" && user.State != "invited"):
		return mail.ErrNoRecipient
	case user.EmailVerified:
		return ErrAlreadyVerified
	}
	// Before the limit is counted and the older link is ended.
	if _, err := s.o.SMTP.Effective(ctx, tenant); err != nil {
		return err
	}
	subject := user.Subject()
	if _, err := s.o.Limiter.Allow(ctx, ratelimit.EmailVerification, tenant, ratelimit.Subjects{User: subject, Address: user.Email}); err != nil {
		return err
	}
	token, err := s.tokens.Issue(ctx, onetime.Params{
		Tenant: tenant, Purpose: purpose, Subject: subject, TTL: TTL, Replace: true,
		Data: directory.EmailAddressHash(user.Email),
	})
	if err != nil {
		return err
	}
	path, query := s.links.Target(tenant, token)
	// If the address changes before the message is queued, the message goes to
	// the new one with a link that does not work there.
	return s.o.Queue.Enqueue(ctx, mail.Email{
		Tenant: tenant, User: user.ID, Kind: purpose, TTL: TTL,
		Content: mail.Content{
			Subject:    "Verify your email address",
			Paragraphs: []string{"Confirm that this email address is yours. The link works once, for 24 hours."},
			Action:     "Verify email address",
			Path:       path, Query: query,
			Footnote: "If you did not expect this message, you can ignore it.",
		},
	})
}

var (
	confirmPage = page.MustParse(`{{define "content"}}<h1>Verify your email address</h1>
<p>Confirm that the email address that got the link is yours.</p>
<form method="post" action="verify-email">
<input type="hidden" name="csrf" value="{{.}}">
<button type="submit">Verify email address</button>
</form>{{end}}`)

	donePage = page.MustParse(`{{define "content"}}<h1>Email address verified</h1>
<p>Thank you. You can close this window.</p>{{end}}`)
)

// Show serves GET. A link moves its token out of the address first; the page
// itself uses nothing up.
func (s *Service) Show(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	if s.links.Moved(w, r, tenant, issuerURL) {
		return
	}
	token := s.links.Token(r, tenant)
	_, err := s.tokens.Peek(r.Context(), tenant, purpose, token)
	switch {
	case errors.Is(err, onetime.ErrInvalid):
		s.invalid(w, tenant)
	case err != nil:
		s.serverError(w, tenant, err)
	default:
		confirmPage.Render(w, http.StatusOK, "Verify your email address", s.csrf.Token(tenant, token))
	}
}

// Submit serves POST: it uses the token up and marks the address verified.
func (s *Service) Submit(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	token := s.links.Token(r, tenant)
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if !page.SameOrigin(r, s.o.PublicURL) || !s.csrf.Valid(tenant, token, r.PostFormValue("csrf")) {
		page.Error(w, http.StatusForbidden, "Cannot verify the address", "The form is not valid. Open the link in the email again.")
		return
	}
	subject, err := s.verify(r.Context(), tenant, token)
	switch {
	case errors.Is(err, onetime.ErrInvalid):
		s.invalid(w, tenant)
		return
	case err != nil:
		s.serverError(w, tenant, err)
		return
	}
	s.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "user.email_verify", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: subject, Realm: tenant},
		Target:  audit.Target{Type: "user", ID: subject},
		Details: map[string]any{"via": "link"},
	})
	s.links.Forget(w, tenant)
	donePage.Render(w, http.StatusOK, "Email address verified", nil)
}

// verify consumes the token and marks the address in one transaction. A token
// of an address that the user no longer has is invalid.
func (s *Service) verify(ctx context.Context, tenant, token string) (subject string, err error) {
	err = pgx.BeginFunc(ctx, s.o.Pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		used, err := onetime.Consume(ctx, q, tenant, purpose, token)
		if err != nil {
			return err
		}
		var id pgtype.UUID
		if err := id.Scan(used.Subject); err != nil {
			return onetime.ErrInvalid
		}
		n, err := q.VerifyEmailAddress(ctx, dbgen.VerifyEmailAddressParams{TenantID: tenant, ID: id, AddressHash: used.Data})
		if err == nil && n == 0 {
			err = onetime.ErrInvalid
		}
		subject = used.Subject
		return err
	})
	return subject, err
}

func (s *Service) invalid(w http.ResponseWriter, tenant string) {
	s.links.Forget(w, tenant)
	page.Error(w, http.StatusBadRequest, "Cannot verify the address", "This link is not valid, has expired or was used. Ask for a new one.")
}

func (s *Service) serverError(w http.ResponseWriter, tenant string, err error) {
	s.o.Logger.Error("cannot verify an email address", "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, "Something went wrong", "Try again in a moment.")
}
