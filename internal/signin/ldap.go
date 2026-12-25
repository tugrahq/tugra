package signin

import (
	"context"
	"errors"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ldapauth"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/password"
)

// LDAPOptions give the Authenticator the LDAP servers of the tenants. LDAP is
// reached from here only: the direct API, the password form of the built-in
// page (also when the page was opened by an application's login_url), the
// account page and the admin panel all sign people in through
// (*Authenticator).Authenticate, so none of them has a second place to check.
type LDAPOptions struct {
	Store  *ldapauth.Store
	Client *ldapauth.Client
	// Audit records the users and identities that a sign-in creates.
	Audit *audit.Recorder
}

// WithLDAP turns on the sign-in with the LDAP servers of the tenants. Call it
// before the Authenticator is used.
func (a *Authenticator) WithLDAP(o LDAPOptions) *Authenticator {
	a.ldap = &o
	return a
}

// check says whether the password is right, here or at the LDAP server of the
// tenant.
func (a *Authenticator) check(ctx context.Context, tenant, login, secret string, admit directory.Admit, budget directory.Budget, withLDAP bool) (directory.User, error) {
	if withLDAP && a.ldap != nil {
		set, ok, err := a.ldap.Store.Effective(ctx, tenant)
		if err != nil {
			// A server that cannot be set up is not a reason to lock out the
			// people who have a password here.
			a.logger.Error("cannot read the LDAP settings", "tenant", logsafe.Clean(tenant), "error", err.Error())
		} else if ok {
			return a.checkLDAP(ctx, tenant, set, login, secret, admit, budget)
		}
	}
	return directory.AuthenticateUserWithin(ctx, a.pool, tenant, login, secret, admit, budget)
}

// checkLDAP is the check of a tenant that has a server. A person who has a local
// password signs in with it, unless the tenant puts the server first; anybody
// else is looked up at the server. The attempt counts against the same limits
// as a local one, and so does an unknown login, so that neither the answer nor
// its time tells a login of the directory from one of nobody.
func (a *Authenticator) checkLDAP(ctx context.Context, tenant string, set ldapauth.Settings, login, secret string, admit directory.Admit, budget directory.Budget) (directory.User, error) {
	id, local, err := directory.LoginInfo(ctx, a.pool, tenant, login)
	if err != nil {
		return directory.User{}, err
	}
	if local && !set.LDAPFirst {
		return directory.AuthenticateUserWithin(ctx, a.pool, tenant, login, secret, admit, budget)
	}
	if admitted, err := admit(id); err != nil {
		return directory.User{}, err
	} else if !admitted {
		return directory.User{}, a.decoy(ctx, secret)
	}
	if within, err := budget(ctx); err != nil {
		return directory.User{}, err
	} else if !within {
		password.Pad(ctx)
		return directory.User{}, directory.ErrBadLogin
	}
	user, err := a.askLDAP(ctx, tenant, set, login, secret)
	switch {
	case err == nil:
		return user, nil
	case local:
		// The server did not let the person in, and the tenant puts it first: the
		// local password is the second chance. It was admitted above already.
		return directory.AuthenticateUserWithin(ctx, a.pool, tenant, login, secret, nil, nil)
	case errors.Is(err, directory.ErrBadLogin):
		return directory.User{}, a.decoy(ctx, secret)
	}
	return directory.User{}, err
}

// decoy takes the time of a password check that has no account and answers as a
// wrong password does.
func (a *Authenticator) decoy(ctx context.Context, secret string) error {
	if err := directory.Decoy(password.Anonymous(ctx), secret); err != nil {
		return err
	}
	return directory.ErrBadLogin
}

// askLDAP asks the server and makes the user. It returns directory.ErrBadLogin
// for every reason that a person is not let in: not in the directory, a wrong
// password, a server that could not be used, a tenant that does not sign people
// up. The reason is in the log, as a class, and never in the answer.
func (a *Authenticator) askLDAP(ctx context.Context, tenant string, set ldapauth.Settings, login, secret string) (directory.User, error) {
	entry, err := a.ldap.Client.Authenticate(ctx, tenant, set, login, secret)
	if err != nil {
		if ctx.Err() != nil {
			return directory.User{}, ctx.Err()
		}
		if !ldapauth.IsCredentials(err) {
			a.logger.Warn("the LDAP server could not be used", "tenant", logsafe.Clean(tenant), "class", ldapauth.ClassOf(err))
		}
		return directory.User{}, directory.ErrBadLogin
	}
	res, err := directory.ResolveSocialPolicy(ctx, a.pool, tenant, directory.SocialClaims{
		Provider: directory.ProviderLDAP, Subject: entry.Subject, Email: entry.Email, Name: entry.Name, EmailVerified: entry.Email != "",
	}, directory.SocialPolicy{AllowSignUp: set.AllowSignUp, LinkByEmail: set.LinkByEmail, DefaultRoles: set.DefaultRoles})
	if err != nil {
		if reason := socialReason(err); reason != "" {
			a.logger.Info("an LDAP sign-in was refused", "tenant", logsafe.Clean(tenant), "reason", reason)
			return directory.User{}, directory.ErrBadLogin
		}
		return directory.User{}, err
	}
	a.recordLDAP(ctx, tenant, res)
	return res.User, nil
}

// socialReason names why the rules of directory.ResolveSocialPolicy refuse a
// person, or "" for any other error.
func socialReason(err error) string {
	switch {
	case errors.Is(err, directory.ErrSocialEmailMissing):
		return "email_missing"
	case errors.Is(err, directory.ErrSocialEmailNotVerified):
		return "email_not_verified"
	case errors.Is(err, directory.ErrSocialSignUpDisabled):
		return "sign_up_disabled"
	case errors.Is(err, directory.ErrSocialUserNotUsable):
		return "user_not_usable"
	case errors.Is(err, directory.ErrSocialAccountExists):
		return "account_exists"
	case errors.Is(err, directory.ErrSocialAccountPrivileged):
		return "account_privileged"
	}
	return ""
}

// recordLDAP audits a new user and a new identity. A sign-in of a known identity
// is the sign-in event of the caller.
func (a *Authenticator) recordLDAP(ctx context.Context, tenant string, res directory.SocialResult) {
	if res.Outcome == directory.OutcomeSignedIn || a.ldap.Audit == nil {
		return
	}
	subject := directory.UUIDString(res.User.ID)
	actor := audit.Actor{Type: audit.User, ID: subject, Realm: tenant}
	target := audit.Target{Type: "user", ID: subject}
	if res.Outcome == directory.OutcomeCreated {
		a.ldap.Audit.Record(ctx, audit.Event{
			Tenant: tenant, Action: "user.create", Outcome: audit.Success, Actor: actor, Target: target,
			Details: map[string]any{"via": "ldap", "idp": directory.ProviderLDAP},
		})
	}
	a.ldap.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: "identity.link", Outcome: audit.Success, Actor: actor, Target: target,
		Details: map[string]any{
			"idp": directory.ProviderLDAP, "how": res.How, "email_verified_before": res.EmailVerifiedBefore,
			"password_cleared": res.PasswordCleared, "sessions_ended": res.SessionsEnded,
		},
	})
	if res.SessionsEnded {
		a.ldap.Audit.Record(ctx, audit.Event{
			Tenant: tenant, Action: "session.end", Outcome: audit.Success,
			Actor: audit.Actor{Type: audit.Anonymous, Realm: tenant}, Target: target,
			Details: map[string]any{"via": "ldap", "idp": directory.ProviderLDAP, "reason": "account_cleaned"},
		})
	}
}
