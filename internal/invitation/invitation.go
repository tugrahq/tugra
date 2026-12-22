// Package invitation lets administrators invite people by email. An invitation
// is a user in the state invited and a link that works once. Who follows it
// chooses a password, which makes the user active.
package invitation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/maillink"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/signin"
)

// Path is the path of the page of a link below the issuer of a tenant.
const Path = "/accept-invitation"

// ErrNotInvited reports that there is no invitation to send.
var ErrNotInvited = errors.New("the user is not invited")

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
	// Then, if set, may answer after an invitation was accepted, instead of
	// the page that says it is done. It returns true if it answered. It is how a
	// tenant that requires a second factor sets up the first one right away: the
	// invitation proved control of the email address.
	Then func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID) bool
}

// Service sends invitations and serves the page of their links.
type Service struct {
	o      Options
	tokens *onetime.Store
	links  maillink.Links
	page   *maillink.PasswordPage
}

// New returns a Service.
func New(o Options) (*Service, error) {
	links, err := maillink.New(o.PublicURL, "invite", Path)
	if err != nil {
		return nil, err
	}
	s := &Service{o: o, tokens: onetime.New(o.Pool), links: links}
	s.page = &maillink.PasswordPage{
		Links: links, Tokens: s.tokens, Purpose: directory.PurposeInvitation, CSRF: page.NewCSRF(o.CSRFKeys...),
		PublicURL: o.PublicURL, SetUser: s.accept, Then: o.Then, Logger: o.Logger,
		Texts: maillink.PasswordTexts{
			Title: "Accept your invitation", Note: "Choose a password for your account.", Button: "Create account",
			DoneTitle: "Invitation accepted", Done: "Go to the application and sign in with your email address and password.",
			Refused: "Cannot accept the invitation",
			Invalid: "This invitation is not valid, has expired or was used. Ask an administrator for a new one.",
		},
	}
	return s, nil
}

// Invite describes an invitation.
type Invite struct {
	Email, Name string
	// Roles are those the user gets. The caller of Invite has checked that they
	// exist and may be assigned.
	Roles []string
	// TTL is how long the link works; zero takes the setting of the tenant.
	TTL time.Duration
	// May says whether an invited user that exists already may be changed.
	May func(context.Context, pgtype.UUID) (bool, error)
}

// Result is what an invitation did. It must not be told to the caller, who
// would learn from it whether the address belongs to a user.
type Result struct {
	// UserID is the user with the address, if there is one.
	UserID string
	// Sent says that a link was queued.
	Sent bool
}

// Invite creates an invited user with the address and sends them a link. A user
// who is invited already gets the roles and a new link. For any other user of
// the address nothing happens. It returns directory.ErrInvalid,
// mail.ErrNotConfigured or a *ratelimit.LimitedError, none of which depends on
// whether there is a user.
func (s *Service) Invite(ctx context.Context, tenant string, in Invite) (Result, error) {
	email, err := identity.Email(in.Email)
	if err != nil || !mail.ValidAddress(email) {
		return Result{}, fmt.Errorf("%w: email is not an email address", directory.ErrInvalid)
	}
	if err := s.allow(ctx, tenant, email); err != nil {
		return Result{}, err
	}
	user, err := directory.UserByEmail(ctx, s.o.Pool, tenant, email)
	switch {
	case errors.Is(err, directory.ErrNotFound):
		user, err = directory.CreateInvitedUser(ctx, s.o.Pool, tenant, directory.Profile{Email: email, Name: in.Name}, in.Roles)
		if err != nil {
			return Result{}, err
		}
	case err != nil:
		return Result{}, err
	default:
		may := false
		if user.State == "invited" {
			if may, err = in.May(ctx, user.ID); err != nil {
				return Result{}, err
			}
		}
		if !may {
			return Result{UserID: user.Subject()}, nil
		}
		for _, role := range in.Roles {
			if err := directory.AssignRole(ctx, s.o.Pool, tenant, user.ID, role); err != nil {
				return Result{}, err
			}
		}
	}
	if err := s.send(ctx, tenant, user, in.TTL); err != nil {
		return Result{}, err
	}
	return Result{UserID: user.Subject(), Sent: true}, nil
}

// Resend sends an invited user a new link. The older ones stop working. It
// returns ErrNotInvited, mail.ErrNotConfigured or a *ratelimit.LimitedError.
func (s *Service) Resend(ctx context.Context, tenant string, user directory.User) error {
	if user.State != "invited" || user.Email == "" {
		return ErrNotInvited
	}
	if err := s.allow(ctx, tenant, user.Email); err != nil {
		return err
	}
	return s.send(ctx, tenant, user, 0)
}

// allow checks what has to hold before a message, without looking at users.
func (s *Service) allow(ctx context.Context, tenant, email string) error {
	if tenant == directory.SystemTenant {
		return fmt.Errorf("%w: the system realm has no email flows", directory.ErrInvalid)
	}
	// Before the limit is counted and an older link is ended.
	if _, err := s.o.SMTP.Effective(ctx, tenant); err != nil {
		return err
	}
	_, err := s.o.Limiter.Allow(ctx, ratelimit.Invitation, tenant, ratelimit.Subjects{Address: email})
	return err
}

func (s *Service) send(ctx context.Context, tenant string, user directory.User, ttl time.Duration) error {
	if ttl == 0 {
		settings, err := directory.GetSessionSettings(ctx, s.o.Pool, tenant)
		if err != nil {
			return err
		}
		ttl = settings.InvitationTTL
	}
	token, err := s.tokens.Issue(ctx, onetime.Params{
		Tenant: tenant, Purpose: directory.PurposeInvitation, Subject: user.Subject(), TTL: ttl, Replace: true,
		Data: directory.EmailAddressHash(user.Email),
	})
	if err != nil {
		return err
	}
	path, query := s.links.Target(tenant, token)
	until := time.Now().Add(ttl).UTC().Format("2 January 2006 at 15:04 UTC")
	return s.o.Queue.Enqueue(ctx, mail.Email{
		Tenant: tenant, User: user.ID, Kind: directory.PurposeInvitation, TTL: ttl,
		Content: mail.Content{
			Subject:    "You are invited",
			Paragraphs: []string{"An account was made for this email address. Choose a password to use it. The link works once, until " + until + "."},
			Action:     "Accept invitation",
			Path:       path, Query: query,
			Footnote: "If you did not expect this message, you can ignore it.",
		},
	})
}

// Accept uses up the token of an invitation and makes its user active with the
// password. It returns onetime.ErrInvalid for a token that does not work and
// directory.ErrInvalid for a password that the policy refuses, which leaves the
// token unused.
func (s *Service) Accept(ctx context.Context, tenant, token, password string) error {
	_, err := s.accept(ctx, tenant, token, password)
	return err
}

// accept is Accept that returns the id of the user.
func (s *Service) accept(ctx context.Context, tenant, token, password string) (pgtype.UUID, error) {
	// Before the password is hashed, which is costly on purpose.
	if _, err := s.tokens.Peek(ctx, tenant, directory.PurposeInvitation, token); err != nil {
		return pgtype.UUID{}, err
	}
	if !signin.ValidPassword(password) {
		return pgtype.UUID{}, fmt.Errorf("%w: the password is too short or too long", directory.ErrInvalid)
	}
	user, err := directory.AcceptInvitation(ctx, s.o.Pool, tenant, token, password)
	if err != nil {
		return pgtype.UUID{}, err
	}
	// Attempts to sign in before there was a password do not lock the user out.
	if err := s.o.Limiter.ClearUser(ctx, ratelimit.SignIn, tenant, user.Subject(), user.Email, user.Username); err != nil {
		s.o.Logger.Error("cannot clear the sign-in lockout", "tenant", logsafe.Clean(tenant), "error", err.Error())
	}
	s.o.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: "invitation.accept", Outcome: audit.Success,
		Actor:  audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		Target: audit.Target{Type: "user", ID: user.Subject()},
	})
	return user.ID, nil
}

// Show serves GET of the page of a link.
func (s *Service) Show(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	s.page.Show(w, r, tenant, issuerURL)
}

// Submit serves POST of that page.
func (s *Service) Submit(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	s.page.Submit(w, r, tenant, issuerURL)
}
