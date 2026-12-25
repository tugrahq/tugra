package api

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// WithIdentityProviders gives the API the store of the identity providers of the
// tenants. Without it the routes of the providers answer not found.
func (a *API) WithIdentityProviders(s *idpstore.Store) *API {
	a.idps = s
	return a
}

// WithIdentityProbe gives the API what it needs to test the discovery of a
// generic OpenID Connect provider. Without it the test answers not found.
func (a *API) WithIdentityProbe(o *idp.OIDC) *API {
	a.oidc = o
	return a
}

func (c *call) providers() (*idpstore.Store, error) {
	if c.idps == nil || c.tenant == directory.SystemTenant {
		// The system realm has no authorization endpoint, so no providers.
		return nil, directory.ErrNotFound
	}
	return c.idps, nil
}

// redirectURI is the address that the owner registers at the provider. It is
// built from the public URL, never from the request.
func (c *call) redirectURI(provider string) string {
	return c.publicURL + "/t/" + url.PathEscape(c.tenant) + "/login/social/" + provider + "/callback"
}

// notificationURL is the address that the owner enters at Apple for the
// server-to-server notifications. Google has none.
func (c *call) notificationURL(provider string) string {
	if provider != idpstore.Apple {
		return ""
	}
	return c.publicURL + "/t/" + url.PathEscape(c.tenant) + "/login/social/apple/notifications"
}

func (c *call) identityProviderBody(s idpstore.Stored) identityProviderBody {
	return identityProviderBody{
		Provider: s.Provider, Type: s.Type, Enabled: s.Enabled, ClientID: s.ClientID, AllowSignUp: s.AllowSignUp, AdditionalClientIDs: s.AdditionalClientIDs,
		DefaultRoles: s.DefaultRoles, AllowedDomains: s.AllowedDomains,
		TeamID: s.TeamID, KeyID: s.KeyID,
		Issuer: s.Issuer, Scopes: s.Scopes, ButtonLabel: s.ButtonLabel, LinkByEmail: s.LinkByEmail, EmailTrust: genericTrust(s), MicrosoftTenant: s.MicrosoftTenant,
		ClientSecretSet: s.ClientSecretSet, PrivateKeySet: s.PrivateKeySet, Locked: s.Locked,
		RedirectURI: c.redirectURI(s.Provider), NotificationURL: c.notificationURL(s.Provider),
	}
}

// genericTrust is the email_trust to show: only a generic provider has one.
func genericTrust(s idpstore.Stored) string {
	if s.Type != idpstore.OIDC {
		return ""
	}
	return s.EmailTrust
}

func listIdentityProviders(c *call) (any, error) {
	store, err := c.providers()
	if err != nil {
		return nil, err
	}
	stored, err := store.List(c.ctx(), c.tenant)
	if err != nil {
		return nil, err
	}
	out := identityProviderList{Items: make([]identityProviderBody, len(stored))}
	for i, s := range stored {
		out.Items[i] = c.identityProviderBody(s)
	}
	return out, nil
}

func getIdentityProvider(c *call) (any, error) {
	store, err := c.providers()
	if err != nil {
		return nil, err
	}
	s, err := store.Get(c.ctx(), c.tenant, c.param("provider"))
	if err != nil {
		return nil, err
	}
	return c.identityProviderBody(s), nil
}

func putIdentityProvider(c *call) (any, error) {
	store, err := c.providers()
	if err != nil {
		return nil, err
	}
	provider := c.param("provider")
	if !idpstore.ValidKey(provider) {
		return nil, directory.ErrNotFound
	}
	in, err := decode[identityProviderInput](c)
	if err != nil {
		return nil, err
	}
	cfg := idpstore.Config{
		Provider: provider, ClientID: in.ClientID, Enabled: in.Enabled, AllowSignUp: in.AllowSignUp,
		AdditionalClientIDs: in.AdditionalClientIDs, DefaultRoles: in.DefaultRoles, AllowedDomains: in.AllowedDomains,
		ClientSecret: []byte(in.ClientSecret), TeamID: in.TeamID, KeyID: in.KeyID, PrivateKey: []byte(in.PrivateKey),
		Issuer: in.Issuer, Scopes: in.Scopes, ButtonLabel: in.ButtonLabel, LinkByEmail: in.LinkByEmail, EmailTrust: in.EmailTrust,
		MicrosoftTenant: in.MicrosoftTenant,
	}
	// No secret is part of the details, and neither is the client id: the event
	// says that there is one.
	c.details = map[string]any{"provider": provider, "enabled": in.Enabled, "allow_sign_up": in.AllowSignUp, "client_id_set": in.ClientID != "", "additional_client_ids": len(in.AdditionalClientIDs), "default_roles": in.DefaultRoles, "allowed_domains": len(in.AllowedDomains), "type": idpstore.TypeOf(provider), "link_by_email": in.LinkByEmail, "microsoft_tenant": in.MicrosoftTenant}
	// A provider that links by address can take over any user of the tenant, so
	// the caller has to be allowed to be any of them (the escalation rule).
	if in.LinkByEmail {
		if err := c.p.MayHandleRole(directory.ManagementPermissions, directory.ManagementPermissions); err != nil {
			return nil, err
		}
	}
	// The roles are given to whoever signs up, so the caller may name only the
	// roles that the caller could assign to a user.
	for _, role := range in.DefaultRoles {
		permissions, err := directory.RolePermissions(c.ctx(), c.pool, c.tenant, role)
		if errors.Is(err, directory.ErrNotFound) {
			return nil, fmt.Errorf("%w: default_roles: the role %q does not exist", directory.ErrInvalid, role)
		}
		if err != nil {
			return nil, err
		}
		if err := c.p.MayHandleRole(permissions, permissions); err != nil {
			return nil, err
		}
	}
	if err := store.Put(c.ctx(), c.tenant, cfg); err != nil {
		return nil, err
	}
	return getIdentityProvider(c)
}

func deleteIdentityProvider(c *call) (any, error) {
	store, err := c.providers()
	if err != nil {
		return nil, err
	}
	provider := c.param("provider")
	c.details = map[string]any{"provider": provider, "removed": true}
	return nil, store.Delete(c.ctx(), c.tenant, provider)
}

func toIdentityBody(i directory.Identity) identityBody {
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	return identityBody{
		ID: directory.UUIDString(i.ID), Provider: i.Provider, Email: i.Email,
		CreatedAt: at(i.CreatedAt), LastSignInAt: at(i.LastSignInAt),
	}
}

func listIdentities(c *call) (any, error) {
	id, err := userID(c.param("user"))
	if err != nil {
		return nil, err
	}
	identities, err := directory.ListIdentities(c.ctx(), c.pool, c.tenant, id)
	if err != nil {
		return nil, err
	}
	out := identityList{Items: make([]identityBody, len(identities))}
	for i, identity := range identities {
		out.Items[i] = toIdentityBody(identity)
	}
	return out, nil
}

func unlinkIdentity(c *call) (any, error) {
	identityID, err := userID(c.param("identity")) // an identity id is a uuid too
	if err != nil {
		return nil, err
	}
	user, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	identities, err := directory.ListIdentities(c.ctx(), c.pool, c.tenant, user)
	if err != nil {
		return nil, err
	}
	at := slices.IndexFunc(identities, func(i directory.Identity) bool { return i.ID == identityID })
	if at < 0 {
		return nil, directory.ErrNotFound
	}
	c.details = map[string]any{"idp": identities[at].Provider, "user": directory.UUIDString(user)}
	return nil, directory.UnlinkIdentity(c.ctx(), c.pool, c.tenant, user, identityID)
}

// testIdentityProvider fetches the discovery document and the keys of the
// issuer that is stored for a generic provider, and says whether they are
// usable. The address is the stored one, never one of the request. The answer
// names a class of failure of internal/egress and nothing else: no body, no
// status and no address of the server, so that the call cannot be used to look
// at the network of the installation.
func testIdentityProvider(c *call) (any, error) {
	store, err := c.providers()
	if err != nil {
		return nil, err
	}
	if c.oidc == nil {
		return nil, directory.ErrNotFound
	}
	provider := c.param("provider")
	s, err := store.Get(c.ctx(), c.tenant, provider)
	if err != nil {
		return nil, err
	}
	if s.Type != idpstore.OIDC {
		return nil, invalid("only a generic OpenID Connect provider has a discovery document to test")
	}
	if c.mail.Limiter != nil {
		if _, err := c.mail.Limiter.Allow(c.ctx(), ratelimit.IDPTest, c.tenant, ratelimit.Subjects{User: c.p.Realm + "/" + c.p.Subject}); err != nil {
			return nil, err
		}
	}
	out := identityProviderTest{OK: true}
	if err := c.oidc.Test(c.ctx(), s.Issuer); err != nil {
		out = identityProviderTest{Error: string(egress.ClassOf(err))}
	}
	c.details = map[string]any{"provider": provider, "ok": out.OK}
	if !out.OK {
		c.details["error"] = out.Error
	}
	return out, nil
}

// WithPasskeys gives the API the passkeys, which it lists and removes.
func (a *API) WithPasskeys(s *passkey.Store) *API {
	a.passkeys = s
	return a
}

func listPasskeys(c *call) (any, error) {
	id, err := userID(c.param("user"))
	if err != nil {
		return nil, err
	}
	if _, err := c.user(id); err != nil {
		return nil, err
	}
	out := passkeyList{Items: []passkeyBody{}}
	if c.passkeys == nil {
		return out, nil
	}
	list, err := c.passkeys.List(c.ctx(), c.tenant, id)
	if err != nil {
		return nil, err
	}
	for _, p := range list {
		out.Items = append(out.Items, toPasskeyBody(p))
	}
	return out, nil
}

// removePasskey removes one passkey of a user. The user keeps the others and
// every other way to sign in; whether the last way to sign in goes is decided
// by the store, as for an identity.
func removePasskey(c *call) (any, error) {
	passkeyID, err := userID(c.param("passkey")) // a passkey id is a uuid too
	if err != nil {
		return nil, err
	}
	user, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	if c.passkeys == nil {
		return nil, directory.ErrNotFound
	}
	c.details = map[string]any{"user": directory.UUIDString(user)}
	_, err = c.passkeys.Remove(c.ctx(), c.tenant, user, passkeyID)
	return nil, err
}

func toPasskeyBody(p passkey.Passkey) passkeyBody {
	out := passkeyBody{
		ID: directory.UUIDString(p.ID), Name: p.Name, CreatedAt: p.CreatedAt.UTC().Format(time.RFC3339),
		Transports: p.Transports, BackupEligible: p.BackupEligible, BackupState: p.BackupState, UserVerified: p.UserVerified, CloneWarning: p.CloneWarning,
	}
	if out.Transports == nil {
		out.Transports = []string{}
	}
	if !p.LastUsedAt.IsZero() {
		out.LastUsedAt = p.LastUsedAt.UTC().Format(time.RFC3339)
	}
	return out
}
