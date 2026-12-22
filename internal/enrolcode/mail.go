package enrolcode

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// Kind is the kind of the queued message.
const Kind = "mfa_enrolment_code"

// Service sends a code to the verified email address of a user.
type Service struct {
	Store   *Store
	SMTP    *mail.Store
	Queue   *mail.Queue
	Limiter *ratelimit.Limiter
}

// Send queues a message with a new code to the address of the user, which has
// to be verified. An older code stops working. It returns mail.ErrNoRecipient
// if the user cannot get the code by email, mail.ErrNotConfigured if the tenant
// has no mail server, or a *ratelimit.LimitedError. An administrator issues a
// code to such a user.
func (s *Service) Send(ctx context.Context, tenant string, user directory.User) error {
	switch {
	case tenant == directory.SystemTenant:
		return fmt.Errorf("%w: the system realm has no email flows", mail.ErrNoRecipient)
	case user.Email == "" || !user.EmailVerified || user.State != "active":
		return mail.ErrNoRecipient
	}
	// Before the limit is counted and the older code is ended.
	if _, err := s.SMTP.Effective(ctx, tenant); err != nil {
		return err
	}
	if _, err := s.Limiter.Allow(ctx, ratelimit.EnrolmentCode, tenant, ratelimit.Subjects{ID: user.Subject(), Address: user.Email}); err != nil {
		return err
	}
	code, err := s.Store.Issue(ctx, tenant, user.ID, SourceEmail)
	if err != nil {
		return err
	}
	err = s.Queue.Enqueue(ctx, mail.Email{
		Tenant: tenant, User: user.ID, Kind: Kind, TTL: TTL,
		Content: mail.Content{
			Subject: "Your code to set up a second factor",
			Paragraphs: []string{
				"Type this code where you are setting up your second factor. It works once, for 10 minutes.",
				Format(code),
			},
			Footnote: "If you did not ask for this code, do not share it. Someone may know your password, so change it.",
		},
	})
	if err != nil {
		// Nobody can read the code, so it must not be left open.
		if forget := s.Store.Forget(ctx, tenant, user.ID); forget != nil {
			return fmt.Errorf("%w; and the code stays: %v", err, forget)
		}
		return err
	}
	return nil
}

// Prove is Store.Prove with a limit on the tries of a user. It returns a
// *ratelimit.LimitedError over the limit and ErrInvalid for a code that does not
// work. A right code gives its try back.
func (s *Service) Prove(ctx context.Context, tenant string, user pgtype.UUID, input, binding string) (string, error) {
	attempt, err := s.Limiter.Allow(ctx, ratelimit.EnrolmentProof, tenant, ratelimit.Subjects{ID: directory.UUIDString(user)})
	if err != nil {
		return "", err
	}
	source, err := s.Store.Prove(ctx, tenant, user, input, binding)
	if err != nil {
		return "", err
	}
	// Failing now would only cost the user a try.
	_ = attempt.Succeeded(ctx)
	return source, nil
}
