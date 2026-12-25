package login

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/sso"
)

// links fills the part of the account page that lists the linked accounts of
// the user and the providers that they can still link.
func (a *Account) links(ctx context.Context, tenant string, s sso.Session, user pgtype.UUID, v *homeView) error {
	identities, err := directory.ListIdentities(ctx, a.o.Pool, tenant, user)
	if err != nil {
		return err
	}
	var offered []Button
	if a.o.Links != nil {
		if offered, err = a.o.Links.Offered(ctx, tenant); err != nil {
			return err
		}
	}
	if v.HasPassword, err = directory.HasPassword(ctx, a.o.Pool, tenant, user); err != nil {
		return err
	}
	v.CanChange = v.HasPassword || s.Age <= RecentAuth
	for _, i := range identities {
		v.Identities = append(v.Identities, homeIdentity{
			ID: directory.UUIDString(i.ID), Label: label(i.Provider, offered), Email: i.Email, Linked: i.CreatedAt.UTC().Format(time.DateOnly),
		})
	}
	for _, b := range offered {
		if !slices.ContainsFunc(identities, func(i directory.Identity) bool { return i.Provider == b.Key }) {
			v.Offer = append(v.Offer, homeProvider{Name: b.Key, Label: b.Text()})
		}
	}
	v.ShowLinks = len(v.Identities) > 0 || len(v.Offer) > 0
	return nil
}

// label is the name of a provider on the page: what the tenant calls it, or
// else the name of Google or Apple, or the key.
func label(provider string, offered []Button) string {
	for _, b := range offered {
		if b.Key == provider {
			return b.Text()
		}
	}
	return Button{Key: provider}.Text()
}

// reauthenticate makes the user prove who they are again before they link or
// unlink an account, whatever the session says: a user with a password types
// it, a user without one needs a sign-in that is recent. It answers and
// returns false if the proof is missing.
func (a *Account) reauthenticate(w http.ResponseWriter, r *http.Request, tenant, action, what string, s sso.Session, user directory.User, secret string) bool {
	show := func(status int, problem string) { a.fail(w, r, status, tenant, s, user, problem) }
	has, err := directory.HasPassword(r.Context(), a.o.Pool, tenant, user.ID)
	if err != nil {
		a.serverError(w, "cannot read the account", tenant, err)
		return false
	}
	if has {
		return a.verify(w, r, tenant, action, user, secret, show)
	}
	if s.Age > RecentAuth {
		a.record(r, tenant, action, audit.Failure, user, "reauth_required")
		show(http.StatusUnauthorized, "Sign in again to change your "+what+", then open this page.")
		return false
	}
	return true
}

// link starts the flow that links an account at a provider.
func (a *Account) link(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, s sso.Session, user directory.User, provider, secret string) {
	const action = "identity.link"
	if !a.reauthenticate(w, r, tenant, action, "linked accounts", s, user, secret) {
		return
	}
	var offered []Button
	var err error
	if a.o.Links != nil {
		offered, err = a.o.Links.Offered(r.Context(), tenant)
	}
	if err != nil {
		a.serverError(w, "cannot read the identity providers", tenant, err)
		return
	}
	if !slices.ContainsFunc(offered, func(b Button) bool { return b.Key == provider }) {
		a.fail(w, r, http.StatusNotFound, tenant, s, user, "This site does not offer that provider.")
		return
	}
	a.o.Links.StartLink(w, r, tenant, issuerURL, provider, user, s.ID)
}

// unlink removes one linked account, unless it is the last way to sign in.
func (a *Account) unlink(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, raw, secret string) {
	const action = "identity.unlink"
	if !a.reauthenticate(w, r, tenant, action, "linked accounts", s, user, secret) {
		return
	}
	var id pgtype.UUID
	identities, err := directory.ListIdentities(r.Context(), a.o.Pool, tenant, user.ID)
	if err != nil {
		a.serverError(w, "cannot read the linked accounts", tenant, err)
		return
	}
	at := -1
	if id.Scan(raw) == nil {
		at = slices.IndexFunc(identities, func(i directory.Identity) bool { return i.ID == id })
	}
	if at < 0 {
		a.fail(w, r, http.StatusNotFound, tenant, s, user, "That account is not linked.")
		return
	}
	err = directory.UnlinkIdentity(r.Context(), a.o.Pool, tenant, user.ID, id)
	switch {
	case errors.Is(err, directory.ErrLastSignInMethod):
		a.record(r, tenant, action, audit.Failure, user, "last_sign_in_method")
		a.fail(w, r, http.StatusConflict, tenant, s, user, "That is the last way you can sign in. Link another account first.")
		return
	case errors.Is(err, directory.ErrNotFound): // unlinked meanwhile
		a.fail(w, r, http.StatusNotFound, tenant, s, user, "That account is not linked.")
		return
	case err != nil:
		a.serverError(w, "cannot unlink an account", tenant, err)
		return
	}
	a.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant},
		Target:  audit.Target{Type: "identity", ID: directory.UUIDString(id)},
		Details: map[string]any{"idp": identities[at].Provider, "user": user.Subject(), "self": true, "via": "account"},
	})
	a.home(w, r, http.StatusOK, tenant, s, user.ID, "The account is unlinked.", "")
}
