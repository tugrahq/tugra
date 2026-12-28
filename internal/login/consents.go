package login

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/sso"
)

// scopeTexts says, on the consent page and the account page, what each scope
// gives.
var scopeTexts = map[string]i18n.Msg{
	directory.ScopeOpenID:        i18n.M("consent.scope_openid"),
	directory.ScopeProfile:       i18n.M("consent.scope_profile"),
	directory.ScopeEmail:         i18n.M("consent.scope_email"),
	directory.ScopePhone:         i18n.M("consent.scope_phone"),
	directory.ScopeOfflineAccess: i18n.M("consent.scope_offline_access"),
}

// ScopeTexts returns what the scopes give, in their order. They are scopes of
// directory.Scopes.
func ScopeTexts(scopes []string) []i18n.Msg {
	out := make([]i18n.Msg, len(scopes))
	for i, s := range scopes {
		out[i] = scopeTexts[s]
	}
	return out
}

type homeApp struct {
	ID, Name string
	Scopes   []i18n.Msg
}

// apps fills the part of the account page that lists the applications the user
// consented to.
func (a *Account) apps(ctx context.Context, tenant string, user pgtype.UUID, v *homeView) error {
	consents, err := directory.ListConsents(ctx, a.o.Pool, tenant, user)
	for _, c := range consents {
		name := c.ClientName
		if name == "" {
			name = c.ClientID
		}
		v.Apps = append(v.Apps, homeApp{ID: c.ClientID, Name: name, Scopes: ScopeTexts(c.Scopes)})
	}
	return err
}

// revokeConsent removes what the user granted to an application, which also
// ends the sessions of the user there.
func (a *Account) revokeConsent(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, client, secret string) {
	const action = "consent.revoke"
	if !a.reauthenticate(w, r, tenant, action, "apps", s, user, secret) {
		return
	}
	// The id of the form is looked up in the grants of the user, so a text of
	// the request reaches neither the database as it is nor the audit log.
	consents, err := directory.ListConsents(r.Context(), a.o.Pool, tenant, user.ID)
	if err != nil {
		a.serverError(w, "cannot read the consents", tenant, err)
		return
	}
	for _, c := range consents {
		if c.ClientID != client {
			continue
		}
		err := directory.RevokeConsent(r.Context(), a.o.Pool, tenant, user.ID, c.ClientID)
		if errors.Is(err, directory.ErrNotFound) { // revoked meanwhile
			break
		}
		if err != nil {
			a.serverError(w, "cannot revoke a consent", tenant, err)
			return
		}
		a.o.Audit.Record(r.Context(), audit.Event{
			Tenant: tenant, Action: action, Outcome: audit.Success,
			Actor:   audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
			Target:  audit.Target{Type: "client", ID: c.ClientID},
			Details: map[string]any{"user": user.Subject(), "via": "account"},
		})
		a.home(w, r, http.StatusOK, tenant, s, user.ID, i18n.M("account.access_removed"), nil)
		return
	}
	a.fail(w, r, http.StatusNotFound, tenant, s, user, i18n.M("account.no_access"))
}
