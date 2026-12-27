package login

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sso"
)

// tokenView is a personal access token on the account page.
type tokenView struct {
	ID, Name, Scopes string
	Expires, Used    i18n.Msg
}

// tokensView is the part of the account page for personal access tokens. It is
// shown only if the tenant turned them on.
type tokensView struct {
	Show bool
	// New is the text of a token that was just made, shown once.
	New  string
	List []tokenView
	// Choices are what a token may be limited to: the OpenID Connect scopes and
	// the permissions that the user holds now.
	Choices              []string
	MaxDays, DefaultDays int
	CanNever             bool
}

// tokens fills the part of the account page for personal access tokens.
func (a *Account) tokens(ctx context.Context, tenant string, user pgtype.UUID, newToken string, v *homeView) error {
	settings, err := directory.GetPersonalTokenSettings(ctx, a.o.Pool, tenant)
	if err != nil || !settings.Enabled || tenant == directory.SystemTenant {
		return err
	}
	list, err := directory.ListPersonalTokens(ctx, a.o.Pool, tenant, user)
	if err != nil {
		return err
	}
	access, err := directory.UserAccess(ctx, a.o.Pool, tenant, user)
	if err != nil {
		return err
	}
	now := time.Now()
	t := tokensView{Show: true, New: newToken, MaxDays: settings.MaxDays, DefaultDays: directory.DefaultPersonalTokenDays, CanNever: settings.MaxDays == 0}
	if settings.MaxDays == 0 {
		t.MaxDays = directory.MaxPersonalTokenMaxDays
	} else {
		t.DefaultDays = min(t.DefaultDays, settings.MaxDays)
	}
	t.Choices = append(slices.Clone(directory.TokenScopes), access.Permissions...)
	for _, p := range list {
		row := tokenView{ID: p.ID, Name: p.Name, Scopes: strings.Join(p.Scopes, " "), Expires: i18n.M("tokens.never_expires"), Used: i18n.M("common.never_used")}
		if !p.ExpiresAt.IsZero() {
			row.Expires = i18n.M("tokens.expires", "date", p.ExpiresAt.UTC().Format(time.DateOnly))
			if p.Expired(now) {
				row.Expires = i18n.M("tokens.expired", "date", p.ExpiresAt.UTC().Format(time.DateOnly))
			}
		}
		if !p.LastUsedAt.IsZero() {
			row.Used = i18n.M("common.last_used", "date", p.LastUsedAt.UTC().Format(time.DateOnly))
			if p.LastUsedIP.IsValid() {
				row.Used = i18n.M("tokens.last_used_from", "date", p.LastUsedAt.UTC().Format(time.DateOnly), "address", p.LastUsedIP.String())
			}
		}
		t.List = append(t.List, row)
	}
	v.Tokens = t
	return nil
}

// tokenProblem is the text for a token that could not be made, if the cause is the user's.
func tokenProblem(err error) (status int, problem i18n.Msg, ok bool) {
	switch {
	case errors.Is(err, directory.ErrPersonalTokensOff):
		return http.StatusNotFound, i18n.M("tokens.off"), true
	case errors.Is(err, directory.ErrTooManyTokens):
		return http.StatusConflict, i18n.M("tokens.limit"), true
	case errors.Is(err, directory.ErrInvalid):
		return http.StatusBadRequest, i18n.M("tokens.not_allowed", "reason", directory.Explanation(err)), true
	}
	return 0, nil, false
}

// createToken makes a token, after the password of the user.
func (a *Account) createToken(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, values url.Values) {
	const action = "pat.create"
	show := func(status int, problem i18n.Msg) { a.fail(w, r, status, tenant, s, user, problem) }
	if !a.verify(w, r, tenant, action, user, values.Get("password"), show) {
		return
	}
	in := directory.NewPersonalToken{Name: values.Get("token_name"), Scopes: values["token_scope"], Never: values.Get("token_never") != ""}
	if days := strings.TrimSpace(values.Get("token_days")); days != "" {
		n, err := strconv.Atoi(days)
		if err != nil {
			show(http.StatusBadRequest, i18n.M("tokens.days_nan"))
			return
		}
		in.Days = &n
	}
	if a.o.Limiter != nil {
		if _, err := a.o.Limiter.Allow(r.Context(), ratelimit.PersonalTokenCreate, tenant, ratelimit.Subjects{ID: user.Subject()}); err != nil {
			var limited *ratelimit.LimitedError
			if errors.As(err, &limited) {
				w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
				a.record(r, tenant, action, audit.Failure, user, "rate_limited")
				show(http.StatusTooManyRequests, i18n.M("tokens.too_fast"))
				return
			}
			a.serverError(w, "cannot count the personal access tokens", tenant, err)
			return
		}
	}
	id, secret, text := pat.Generate()
	made, err := directory.CreatePersonalToken(r.Context(), a.o.Pool, tenant, user.ID, id, pat.Hash(secret), in, time.Now())
	if status, problem, ok := tokenProblem(err); ok {
		a.record(r, tenant, action, audit.Failure, user, "invalid_request")
		show(status, problem)
		return
	}
	if err != nil {
		a.serverError(w, "cannot make a personal access token", tenant, err)
		return
	}
	a.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		Target:  audit.Target{Type: "token", ID: made.ID},
		Details: map[string]any{"scopes": made.Scopes, "expires": !made.ExpiresAt.IsZero(), "user": user.Subject(), "via": "account"},
	})
	a.homeToken(w, r, http.StatusOK, tenant, s, user.ID, i18n.M("tokens.made"), nil, text)
}

// revokeToken revokes one token of the user, after their password.
func (a *Account) revokeToken(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, id, secret string) {
	const action = "pat.revoke"
	show := func(status int, problem i18n.Msg) { a.fail(w, r, status, tenant, s, user, problem) }
	if !a.verify(w, r, tenant, action, user, secret, show) {
		return
	}
	switch err := directory.RevokePersonalToken(r.Context(), a.o.Pool, tenant, user.ID, id); {
	case errors.Is(err, directory.ErrNotFound):
		show(http.StatusNotFound, i18n.M("tokens.cannot_revoke"))
		return
	case err != nil:
		a.serverError(w, "cannot revoke a personal access token", tenant, err)
		return
	}
	a.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		Target:  audit.Target{Type: "token", ID: id},
		Details: map[string]any{"user": user.Subject(), "self": true, "via": "account"},
	})
	a.home(w, r, http.StatusOK, tenant, s, user.ID, i18n.M("tokens.revoked"), nil)
}
