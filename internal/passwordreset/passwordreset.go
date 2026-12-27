// Package passwordreset lets users who forgot their password choose a new one.
// It sends a link that works once to their email address, and serves the pages
// that ask for the link and that the link opens.
package passwordreset

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/maillink"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// Paths of the pages below the issuer of a tenant.
const (
	// RequestPath is the page that asks for a link.
	RequestPath = "/forgot-password"
	// Path is the page that the link opens.
	Path = "/reset-password"
)

const (
	// TTL is how long a link works.
	TTL = time.Hour
	// sendTimeout bounds the work that follows an answered request.
	sendTimeout = 15 * time.Second
	maxForm     = 16 << 10
)

// Options are what the flow needs. All of them are required.
type Options struct {
	Pool     *pgxpool.Pool
	SMTP     *mail.Store
	Queue    *mail.Queue
	Limiter  *ratelimit.Limiter
	Audit    *audit.Recorder
	ClientIP *clientip.Resolver
	// PublicURL is TUGRA_PUBLIC_URL, where forms must come from.
	PublicURL string
	// CSRFKeys sign the token of the form of a link. The first one signs, all of
	// them are accepted.
	CSRFKeys [][]byte
	Logger   *slog.Logger
}

// Service sends reset links and serves their pages.
type Service struct {
	o        Options
	tokens   *onetime.Store
	links    maillink.Links
	password *maillink.PasswordPage
	// pending counts the requests that were answered and are still worked on.
	pending sync.WaitGroup
}

// New returns a Service.
func New(o Options) (*Service, error) {
	links, err := maillink.New(o.PublicURL, "reset", Path)
	if err != nil {
		return nil, err
	}
	s := &Service{o: o, tokens: onetime.New(o.Pool), links: links}
	s.password = &maillink.PasswordPage{
		Links: links, Tokens: s.tokens, Purpose: directory.PurposePasswordReset, CSRF: page.NewCSRF(o.CSRFKeys...),
		PublicURL: o.PublicURL, Set: s.reset, Logger: o.Logger,
		Texts: maillink.PasswordTexts{
			Title: i18n.M("reset.title"), Note: i18n.M("reset.note"), Button: i18n.M("account.change_password"),
			DoneTitle: i18n.M("reset.done_title"), Done: i18n.M("reset.done"),
			Refused: i18n.M("reset.refused"), Invalid: i18n.M("link.invalid"),
		},
	}
	return s, nil
}

// Request asks for a reset link to the address, from the end user at ip, which
// may be invalid. It does the same for every address: whether an account has it
// is looked up after Request returns, so neither the result nor its timing
// tells. It returns directory.ErrInvalid for something that is not an address,
// mail.ErrNotConfigured or a *ratelimit.LimitedError.
func (s *Service) Request(ctx context.Context, tenant, address string, ip netip.Addr) error {
	if tenant == directory.SystemTenant {
		return fmt.Errorf("%w: the system realm has no email flows", directory.ErrInvalid)
	}
	email, err := identity.Email(address)
	if err != nil {
		return fmt.Errorf("%w: %w", directory.ErrInvalid, err)
	}
	if _, err := s.o.SMTP.Effective(ctx, tenant); err != nil {
		return err
	}
	if _, err := s.o.Limiter.Allow(ctx, ratelimit.PasswordReset, tenant, ratelimit.Subjects{Address: email, Source: ip}); err != nil {
		var limited *ratelimit.LimitedError
		if errors.As(err, &limited) {
			s.requested(ctx, tenant, "", "rate_limited")
		}
		return err
	}
	after := context.WithoutCancel(ctx)
	s.pending.Go(func() {
		ctx, cancel := context.WithTimeout(after, sendTimeout)
		defer cancel()
		s.send(ctx, tenant, email)
	})
	return nil
}

// Wait returns when the work of every request so far is done.
func (s *Service) Wait() { s.pending.Wait() }

// Available says whether users of the tenant can get a reset link.
func (s *Service) Available(ctx context.Context, tenant string) bool {
	_, err := s.o.SMTP.Effective(ctx, tenant)
	if err != nil && !errors.Is(err, mail.ErrNotConfigured) {
		s.o.Logger.Error("cannot read the SMTP settings", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	return err == nil
}

// send queues a link for the active user who has the address, if there is one.
// Invited users have an invitation instead, and suspended and deleted users get
// nothing. The address need not be verified: only an administrator can set it,
// and using the link proves it.
func (s *Service) send(ctx context.Context, tenant, email string) {
	user, err := directory.UserByEmail(ctx, s.o.Pool, tenant, email)
	if errors.Is(err, directory.ErrNotFound) || (err == nil && user.State != "active") {
		s.requested(ctx, tenant, "", "no_recipient")
		return
	}
	if err == nil && s.directoryOwns(ctx, tenant, user) {
		s.requested(ctx, tenant, "", "no_recipient")
		return
	}
	if err == nil {
		err = s.enqueue(ctx, tenant, user)
	}
	switch {
	case errors.Is(err, mail.ErrNoRecipient):
		s.requested(ctx, tenant, "", "no_recipient")
	case err != nil:
		s.o.Logger.Error("cannot send a password reset link", "tenant", logsafe.Clean(tenant), "error", err.Error())
	default:
		s.requested(ctx, tenant, user.Subject(), "")
	}
}

// directoryOwns says that the user has no local password and signs in with an
// LDAP identity: the directory holds the password, and a link must not give the
// account a second one that the directory cannot take away. On an error it says
// false, which is what a user without an identity gets.
func (s *Service) directoryOwns(ctx context.Context, tenant string, user directory.User) bool {
	if has, err := directory.HasPassword(ctx, s.o.Pool, tenant, user.ID); err != nil || has {
		return false
	}
	identities, err := directory.ListIdentities(ctx, s.o.Pool, tenant, user.ID)
	if err != nil {
		return false
	}
	for _, i := range identities {
		if i.Provider == directory.ProviderLDAP {
			return true
		}
	}
	return false
}

func (s *Service) enqueue(ctx context.Context, tenant string, user directory.User) error {
	token, err := s.tokens.Issue(ctx, onetime.Params{
		Tenant: tenant, Purpose: directory.PurposePasswordReset, Subject: user.Subject(), TTL: TTL, Replace: true,
		Data: directory.EmailAddressHash(user.Email),
	})
	if err != nil {
		return err
	}
	path, query := s.links.Target(tenant, token)
	return s.o.Queue.Enqueue(ctx, mail.Email{
		Tenant: tenant, User: user.ID, Kind: directory.PurposePasswordReset, TTL: TTL,
		Content: mail.Content{
			Subject:    i18n.M("mail.reset.subject"),
			Paragraphs: []i18n.Msg{i18n.M("mail.reset.body")},
			Action:     i18n.M("mail.reset.action"),
			Path:       path, Query: query,
			Footnote: i18n.M("mail.reset.footnote"),
		},
	})
}

// requested audits a request. The address is not recorded. Without a reason it
// succeeded for user.
func (s *Service) requested(ctx context.Context, tenant, user, reason string) {
	e := audit.Event{
		Tenant: tenant, Action: "user.password_reset_request", Outcome: audit.Success,
		Actor: audit.Actor{Type: audit.Anonymous, Realm: tenant},
	}
	if user != "" {
		e.Target = audit.Target{Type: "user", ID: user}
	}
	if reason != "" {
		e.Outcome, e.Details = audit.Failure, map[string]any{"reason": reason}
	}
	s.o.Audit.Record(ctx, e)
}

var (
	requestPage = page.MustParse(`{{define "content"}}<h1>{{t "reset.request_title"}}</h1>
{{if .}}<p class="alert" id="error" role="alert">{{t .}}</p>
{{end}}<form method="post" action="forgot-password">
<label for="email">{{t "reset.email_label"}}</label>
<input id="email" name="email" type="email" autocomplete="email" autocapitalize="none" spellcheck="false" required autofocus{{if .}} aria-describedby="error"{{end}}>
<button type="submit">{{t "reset.send"}}</button>
</form>{{end}}`)

	sentPage = page.MustParse(`{{define "content"}}<h1>{{t "reset.check_title"}}</h1>
<p>{{t "reset.check"}}</p>{{end}}`)
)

// ShowRequest serves GET of the page that asks for a link.
func (s *Service) ShowRequest(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	if !s.Available(r.Context(), tenant) {
		unavailable(w)
		return
	}
	requestPage.Render(w, http.StatusOK, i18n.M("reset.request_title"), i18n.Msg(nil))
}

// SubmitRequest serves POST of that page. The form belongs to no pending request
// that a CSRF token could be bound to, so the check of its origin protects it.
func (s *Service) SubmitRequest(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	if !page.SameOrigin(r, s.o.PublicURL) {
		page.Error(w, http.StatusForbidden, i18n.M("reset.refused"), i18n.M("reset.cross_site"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	err := s.Request(r.Context(), tenant, r.PostFormValue("email"), s.o.ClientIP.Addr(r))
	var limited *ratelimit.LimitedError
	switch {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		requestPage.Render(w, http.StatusTooManyRequests, i18n.M("reset.request_title"), i18n.M("common.throttled"))
	case errors.Is(err, directory.ErrInvalid):
		requestPage.Render(w, http.StatusBadRequest, i18n.M("reset.request_title"), i18n.M("reset.invalid_email"))
	case errors.Is(err, mail.ErrNotConfigured):
		unavailable(w)
	case err != nil:
		s.serverError(w, tenant, err)
	default:
		sentPage.Render(w, http.StatusOK, i18n.M("reset.check_title"), nil)
	}
}

// Show serves GET of the page of a link.
func (s *Service) Show(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	s.password.Show(w, r, tenant, issuerURL)
}

// Submit serves POST of that page: it uses the token up and sets the password.
func (s *Service) Submit(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	s.password.Submit(w, r.WithContext(ratelimit.WithSource(r.Context(), s.o.ClientIP.Addr(r))), tenant, issuerURL)
}

// reset is the Set of the page of a link.
func (s *Service) reset(ctx context.Context, tenant, token, password string) error {
	user, err := directory.ResetPassword(ctx, s.o.Pool, tenant, token, password)
	if err != nil {
		return err
	}
	// Whoever reads the email of the account may try to sign in again.
	if err := s.o.Limiter.ClearUser(ctx, ratelimit.SignIn, tenant, user.Subject(), user.Email, user.Username); err != nil {
		s.o.Logger.Error("cannot clear the sign-in lockout", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	s.o.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: "user.password_reset", Outcome: audit.Success,
		Actor:  audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		Target: audit.Target{Type: "user", ID: user.Subject()},
	})
	return nil
}

func (s *Service) serverError(w http.ResponseWriter, tenant string, err error) {
	s.o.Logger.Error("cannot reset a password", "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
}

func unavailable(w http.ResponseWriter) {
	page.Error(w, http.StatusNotFound, i18n.M("common.not_available"), i18n.M("reset.unavailable"))
}
