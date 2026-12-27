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
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/maillink"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/password"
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
			Subject:    i18n.M("mail.verify.subject"),
			Paragraphs: []i18n.Msg{i18n.M("mail.verify.body")},
			Action:     i18n.M("mail.verify.action"),
			Path:       path, Query: query,
			Footnote: i18n.M("mail.ignore_unexpected"),
		},
	})
}

// pageData is what the forms of the page need.
type pageData struct {
	CSRF string
	// Password is true when the person has to show the password of the account,
	// or say that it is not theirs.
	Password bool
	// Error is a message for the form.
	Error i18n.Msg
}

var (
	confirmPage = page.MustParse(`{{define "content"}}<h1>{{t "verify.title"}}</h1>
<p>{{t "verify.intro"}}</p>
{{with .Error}}<p role="alert">{{t .}}</p>{{end}}
<form method="post" action="verify-email">
<input type="hidden" name="csrf" value="{{.CSRF}}">
{{if .Password}}<p>{{t "verify.has_password"}}</p>
<p><label>{{t "common.password"}} <input type="password" name="password" autocomplete="current-password"></label></p>
<button type="submit" name="action" value="keep">{{t "verify.button"}}</button>
<button type="submit" name="action" value="discard">{{t "verify.discard"}}</button>
{{else}}<button type="submit">{{t "verify.button"}}</button>{{end}}
</form>{{end}}`)

	donePage = page.MustParse(`{{define "content"}}<h1>{{t "verify.done_title"}}</h1>
<p>{{t "verify.done"}}</p>{{end}}`)

	clearedPage = page.MustParse(`{{define "content"}}<h1>{{t "verify.done_title"}}</h1>
<p>{{t "verify.cleared"}}</p>{{end}}`)
)

// Show serves GET. A link moves its token out of the address first; the page
// itself uses nothing up.
func (s *Service) Show(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	if s.links.Moved(w, r, tenant, issuerURL) {
		return
	}
	token := s.links.Token(r, tenant)
	user, err := s.pending(r.Context(), tenant, token)
	if errors.Is(err, onetime.ErrInvalid) {
		s.invalid(w, tenant)
		return
	}
	if err != nil {
		s.serverError(w, tenant, err)
		return
	}
	confirmPage.Render(w, http.StatusOK, i18n.M("verify.title"), pageData{CSRF: s.csrf.Token(tenant, token), Password: holdsPassword(user)})
}

// pending returns the user that a token that has not been used is for, or
// onetime.ErrInvalid.
func (s *Service) pending(ctx context.Context, tenant, token string) (dbgen.User, error) {
	peeked, err := s.tokens.Peek(ctx, tenant, purpose, token)
	if err != nil {
		return dbgen.User{}, err
	}
	var id pgtype.UUID
	if err := id.Scan(peeked.Subject); err != nil {
		return dbgen.User{}, onetime.ErrInvalid
	}
	user, err := dbgen.New(s.o.Pool).GetUser(ctx, dbgen.GetUserParams{TenantID: tenant, ID: id})
	if errors.Is(err, pgx.ErrNoRows) {
		return dbgen.User{}, onetime.ErrInvalid
	}
	return user, err
}

// holdsPassword says that the link has to be shown the password: somebody may
// have chosen it before the address was verified, and the link only proves the
// mailbox.
func holdsPassword(u dbgen.User) bool {
	return u.State == "active" && !u.EmailVerified && u.PasswordHash.Valid
}

// Credentials says what happened to the credentials of the account.
const (
	credentialsNone    = "none"
	credentialsKept    = "kept"
	credentialsCleared = "cleared"
)

// Submit serves POST: it uses the token up and marks the address verified. An
// account that holds a password keeps it only for a person who shows it.
func (s *Service) Submit(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	token := s.links.Token(r, tenant)
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if !page.SameOrigin(r, s.o.PublicURL) || !s.csrf.Valid(tenant, token, r.PostFormValue("csrf")) {
		page.Error(w, http.StatusForbidden, i18n.M("verify.refused"), i18n.M("maillink.form_invalid"))
		return
	}
	user, err := s.pending(r.Context(), tenant, token)
	if errors.Is(err, onetime.ErrInvalid) {
		s.invalid(w, tenant)
		return
	}
	if err != nil {
		s.serverError(w, tenant, err)
		return
	}
	proven := ""
	if holdsPassword(user) && r.PostFormValue("action") != "discard" {
		ok, err := s.showsPassword(r.Context(), tenant, directory.UUIDString(user.ID), user.PasswordHash.String, r.PostFormValue("password"))
		var limited *ratelimit.LimitedError
		switch {
		case errors.As(err, &limited):
			page.Error(w, http.StatusTooManyRequests, i18n.M("common.too_many_tries"), i18n.M("common.try_later"))
			return
		case err != nil:
			s.serverError(w, tenant, err)
			return
		case !ok:
			confirmPage.Render(w, http.StatusUnprocessableEntity, i18n.M("verify.title"), pageData{
				CSRF: s.csrf.Token(tenant, token), Password: true, Error: i18n.M("account.password_wrong"),
			})
			return
		}
		proven = user.PasswordHash.String
	}
	subject, outcome, err := s.verify(r.Context(), tenant, token, proven)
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
		Details: map[string]any{"via": "link", "account_cleaned": outcome == credentialsCleared},
	})
	s.links.Forget(w, tenant)
	if outcome == credentialsCleared {
		clearedPage.Render(w, http.StatusOK, i18n.M("verify.done_title"), nil)
		return
	}
	donePage.Render(w, http.StatusOK, i18n.M("verify.done_title"), nil)
}

// showsPassword counts the try and checks the password.
func (s *Service) showsPassword(ctx context.Context, tenant, subject, hash, secret string) (bool, error) {
	if _, err := s.o.Limiter.Allow(ctx, ratelimit.VerifyPassword, tenant, ratelimit.Subjects{User: subject}); err != nil {
		return false, err
	}
	if secret == "" {
		return false, nil
	}
	return password.Verify(ctx, hash, secret)
}

// verify consumes the token and marks the address in one transaction. A token
// of an address that the user no longer has is invalid. proven is the password
// hash that the person showed, if any: an account whose address was not
// verified keeps its credentials only if it still holds that very hash,
// otherwise they are removed like those of any pre-registered account.
func (s *Service) verify(ctx context.Context, tenant, token, proven string) (subject, credentials string, err error) {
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
		subject = used.Subject
		user, err := q.GetUserForUpdate(ctx, dbgen.GetUserForUpdateParams{TenantID: tenant, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return onetime.ErrInvalid
		}
		if err != nil {
			return err
		}
		credentials = credentialsNone
		if holdsPassword(user) {
			credentials = credentialsKept
			if proven == "" || proven != user.PasswordHash.String {
				credentials = credentialsCleared
				if err := directory.CleanUnverifiedAccount(ctx, q, tenant, id); err != nil {
					return err
				}
			}
		}
		n, err := q.VerifyEmailAddress(ctx, dbgen.VerifyEmailAddressParams{TenantID: tenant, ID: id, AddressHash: used.Data})
		if err == nil && n == 0 {
			err = onetime.ErrInvalid
		}
		return err
	})
	return subject, credentials, err
}

func (s *Service) invalid(w http.ResponseWriter, tenant string) {
	s.links.Forget(w, tenant)
	page.Error(w, http.StatusBadRequest, i18n.M("verify.refused"), i18n.M("link.invalid"))
}

func (s *Service) serverError(w http.ResponseWriter, tenant string, err error) {
	s.o.Logger.Error("cannot verify an email address", "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
}
