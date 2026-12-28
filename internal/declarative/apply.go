package declarative

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/mail"
)

// systemRealm holds the clients of the system section.
const systemRealm = "system"

// kindSMTP is the kind of the changes to SMTP settings. They are not in the
// ownership table: a block in the file replaces what is there and locks it.
const kindSMTP = "smtp"

// kindIdentityProvider is the kind of the changes to identity provider settings.
// Like SMTP settings they are not in the ownership table: a block in the file
// replaces what is there and locks it. The id is the provider.
const kindIdentityProvider = "idp"

// Option changes how Apply works.
type Option func(*options)

type options struct{ outbound *egress.Policy }

// WithOutbound sets the installation rule for requests to addresses that the
// file names, such as the backchannel_logout_uri of a client (internal/egress).
// Without it the default holds: https only, no address of a private network.
func WithOutbound(p *egress.Policy) Option { return func(o *options) { o.outbound = p } }

// Change is something that applying the file did to an object.
type Change struct {
	Tenant, Kind, ID string
	// Action is created, updated, claimed or released.
	Action string
}

// Result says what applying a file did.
type Result struct {
	// Skipped is set if the database holds a newer revision than the file.
	Skipped bool
	// Applied is the revision the database holds afterwards, zero if none.
	Applied int64
	Changes []Change
}

// Apply makes the database match the file, in one transaction under a database
// lock, so that replicas that start together apply it one after the other. If
// anything is wrong, such as an object of the file that somebody else owns, the
// transaction is rolled back and nothing changes. Objects that were removed from
// the file are released, never deleted. Changes are written to the audit log
// after the commit; recorder may be nil. smtp and idps encrypt the SMTP passwords and the secrets of the identity providers.
func Apply(ctx context.Context, pool *pgxpool.Pool, file File, smtp *mail.Store, idps *idpstore.Store, recorder *audit.Recorder, logger *slog.Logger, opts ...Option) (Result, error) {
	var result Result
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		a := &applier{ctx: ctx, q: dbgen.New(tx), file: file, smtp: smtp, idps: idps, outbound: o.outbound, want: map[object]bool{}}
		var err error
		result, err = a.run()
		return err
	})
	if err != nil {
		return Result{}, err
	}
	if result.Skipped {
		logger.Warn("the configuration file is older than the one that was applied, so it is not applied",
			"revision", file.Revision, "applied", result.Applied)
		return result, nil
	}
	for _, c := range result.Changes {
		if recorder == nil {
			break
		}
		realm := c.Tenant
		recorder.Record(ctx, audit.Event{
			Tenant: realm, Action: "config." + auditVerb[c.Action], Outcome: "success",
			Actor:   audit.Actor{Type: audit.Configuration, ID: "file", Realm: systemRealm},
			Target:  audit.Target{Type: c.Kind, ID: c.ID},
			Details: map[string]any{"revision": file.Revision},
		})
	}
	logger.Info("the configuration file is applied", "revision", file.Revision, "changes", len(result.Changes))
	return result, nil
}

// auditVerb names a change in the audit log, where actions use the base form of the verb.
var auditVerb = map[string]string{"created": "create", "updated": "update", "claimed": "claim", "released": "release"}

type object struct{ tenant, kind, id string }

type applier struct {
	ctx      context.Context
	q        *dbgen.Queries
	file     File
	smtp     *mail.Store
	idps     *idpstore.Store
	outbound *egress.Policy
	want     map[object]bool
	changes  []Change
	problems []error
}

func (a *applier) run() (Result, error) {
	if err := a.q.LockConfig(a.ctx); err != nil {
		return Result{}, err
	}
	applied, err := a.q.GetConfigRevision(a.ctx)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		applied = 0
	case err != nil:
		return Result{}, err
	}
	if a.file.Revision != 0 && a.file.Revision < applied {
		return Result{Skipped: true, Applied: applied}, nil
	}

	for _, c := range a.file.System.Clients {
		if err := a.client(systemRealm, c); err != nil {
			return Result{}, err
		}
	}
	if err := a.defineSMTP(systemRealm, a.file.System.SMTP); err != nil {
		return Result{}, err
	}
	if err := a.systemSettings(); err != nil {
		return Result{}, err
	}
	for _, t := range a.file.Tenants {
		if err := a.tenant(t); err != nil {
			return Result{}, err
		}
	}
	if err := a.release(); err != nil {
		return Result{}, err
	}
	if err := a.releaseSMTP(); err != nil {
		return Result{}, err
	}
	if err := a.releaseIdentityProviders(); err != nil {
		return Result{}, err
	}
	if len(a.problems) > 0 {
		return Result{}, fmt.Errorf("the configuration file cannot be applied:\n%w", errors.Join(a.problems...))
	}
	if a.file.Revision > applied {
		applied = a.file.Revision
		if err := a.q.SetConfigRevision(a.ctx, applied); err != nil {
			return Result{}, err
		}
	}
	return Result{Applied: applied, Changes: a.changes}, nil
}

func (a *applier) problem(format string, args ...any) {
	a.problems = append(a.problems, fmt.Errorf(format, args...))
}

// object brings one object of the file under its ownership and writes it. It
// decides from the ownership table and the state of the database whether the
// file may do that.
func (a *applier) object(o object, adopt bool, write func(exists bool) error) error {
	a.want[o] = true
	before, exists, err := a.digest(o)
	if err != nil {
		return err
	}
	row, err := a.q.GetConfigObject(a.ctx, dbgen.GetConfigObjectParams{TenantID: o.tenant, Kind: o.kind, ID: o.id})
	known := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var action string
	switch {
	case !exists:
		action = "created"
	case known && row.State == "owned":
		action = "updated"
	case known && row.State == "released" && bytes.Equal(row.Digest, before):
		action = "claimed"
	case adopt:
		action = "claimed"
	default:
		a.problem("%s %s in %s exists and the file does not own it. Look at the object first: to let the file take it over and overwrite what it holds now, add adopt: true to this object in the file; otherwise use another id in the file", o.kind, o.id, o.tenant)
		return nil
	}
	if err := write(exists); err != nil {
		return fmt.Errorf("%s %s in %s: %w", o.kind, o.id, o.tenant, err)
	}
	after, _, err := a.digest(o)
	if err != nil {
		return err
	}
	if action != "updated" || !bytes.Equal(before, after) {
		a.changes = append(a.changes, Change{Tenant: o.tenant, Kind: o.kind, ID: o.id, Action: action})
	}
	return a.q.SetConfigObject(a.ctx, dbgen.SetConfigObjectParams{TenantID: o.tenant, Kind: o.kind, ID: o.id, State: "owned", Digest: []byte{}})
}

// systemSettings writes the settings block of the system realm. The block
// replaces the settings and locks them, as an smtp block does. The system realm
// exists always, so the block needs no adopt.
func (a *applier) systemSettings() error {
	o := object{systemRealm, directory.KindSettings, systemRealm}
	if !a.file.System.SettingsDefined {
		return nil
	}
	a.want[o] = true
	s := a.file.System.Settings
	before, err := a.q.TenantSettings(a.ctx, systemRealm)
	if err != nil {
		return err
	}
	beforeBranding, err := a.q.TenantBranding(a.ctx, systemRealm)
	if err != nil {
		return err
	}
	row, err := a.q.GetConfigObject(a.ctx, dbgen.GetConfigObjectParams{TenantID: o.tenant, Kind: o.kind, ID: o.id})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	owned := err == nil && row.State == "owned"
	if _, err := a.q.UpdateTenantSettings(a.ctx, tenantSettingsParams(systemRealm, s)); err != nil {
		return fmt.Errorf("settings of %s: %w", systemRealm, err)
	}
	after, err := a.q.TenantSettings(a.ctx, systemRealm)
	if err != nil {
		return err
	}
	afterBranding, err := a.q.TenantBranding(a.ctx, systemRealm)
	if err != nil {
		return err
	}
	switch {
	case !owned:
		a.changes = append(a.changes, Change{Tenant: o.tenant, Kind: "settings", ID: o.id, Action: "claimed"})
	case fmt.Sprint(before, beforeBranding) != fmt.Sprint(after, afterBranding):
		a.changes = append(a.changes, Change{Tenant: o.tenant, Kind: "settings", ID: o.id, Action: "updated"})
	}
	return a.q.SetConfigObject(a.ctx, dbgen.SetConfigObjectParams{TenantID: o.tenant, Kind: o.kind, ID: o.id, State: "owned", Digest: []byte{}})
}

// tenantSettingsParams are the settings of a tenant as the query takes them.
func tenantSettingsParams(id string, s directory.Settings) dbgen.UpdateTenantSettingsParams {
	return dbgen.UpdateTenantSettingsParams{
		ID: id, RefreshIdleSeconds: int32(s.RefreshIdle / time.Second), RefreshMaxSeconds: int32(s.RefreshMax / time.Second),
		SsoIdleSeconds: int32(s.SSOIdle / time.Second), SsoMaxSeconds: int32(s.SSOMax / time.Second),
		TokenMetadataClaims: append([]string{}, s.TokenMetadataClaims...),
		PageTitle:           s.PageTitle, Logo: s.Logo,
		InvitationTtlSeconds: int32(s.InvitationTTL / time.Second),
		MfaPolicy:            string(s.MFA),
		SecurityNotices:      string(s.SecurityNotices),
		AccountPage:          string(s.AccountPage),
		TokenClaims:          string(s.TokenClaims),

		PersonalAccessTokens:              string(s.PersonalTokens),
		PersonalAccessTokenMaxDays:        maxDaysParam(s.PersonalTokenMaxDays),
		PersonalAccessTokenPasswordChange: string(s.PersonalTokenPasswordChange),

		SuspiciousSignIn:  string(s.SuspiciousSignIn),
		ScimEmailVerified: string(s.SCIMEmailVerified),
		DefaultLocale:     s.DefaultLocale,
	}
}

func maxDaysParam(d *int) pgtype.Int4 {
	if d == nil {
		return pgtype.Int4{}
	}
	return pgtype.Int4{Int32: int32(*d), Valid: true}
}

func (a *applier) tenant(t Tenant) error {
	o := object{t.ID, directory.KindTenant, t.ID}
	err := a.object(o, t.Adopt, func(exists bool) error {
		if !exists {
			if err := a.q.CreateTenant(a.ctx, dbgen.CreateTenantParams{ID: t.ID, Name: t.Name}); err != nil {
				return err
			}
		} else if _, err := a.q.RenameTenant(a.ctx, dbgen.RenameTenantParams{ID: t.ID, Name: t.Name}); err != nil {
			return err
		}
		_, err := a.q.UpdateTenantSettings(a.ctx, tenantSettingsParams(t.ID, t.Settings))
		return err
	})
	if err != nil {
		return err
	}
	// Whatever the tenant block holds needs the tenant, which a problem may have prevented.
	if exists, err := a.q.TenantExists(a.ctx, t.ID); err != nil || !exists {
		return err
	}
	if err := a.defineSMTP(t.ID, t.SMTP); err != nil {
		return err
	}
	if err := a.defineIdentityProviders(t); err != nil {
		return err
	}
	for _, p := range t.Permissions {
		err := a.object(object{t.ID, directory.KindPermission, p.Name}, p.Adopt, func(exists bool) error {
			if exists {
				return nil
			}
			return a.q.CreatePermission(a.ctx, dbgen.CreatePermissionParams{TenantID: t.ID, Name: p.Name})
		})
		if err != nil {
			return err
		}
	}
	for _, r := range t.Roles {
		if err := a.role(t.ID, r); err != nil {
			return err
		}
	}
	for _, c := range t.Clients {
		if err := a.client(t.ID, c); err != nil {
			return err
		}
	}
	// The roles exist now, the ones of the file included.
	for _, p := range t.IdentityProviders {
		if err := idpstore.RolesExist(a.ctx, a.q, t.ID, p.DefaultRoles); errors.Is(err, directory.ErrInvalid) {
			a.problem("identity provider %s in %s: %s", p.Provider, t.ID, strings.TrimPrefix(err.Error(), directory.ErrInvalid.Error()+": "))
		} else if err != nil {
			return err
		}
	}
	return nil
}

func (a *applier) role(tenant string, r Role) error {
	for _, p := range r.Permissions {
		if strings.HasPrefix(p, directory.ManagementPrefix) {
			continue
		}
		ok, err := a.q.PermissionExists(a.ctx, dbgen.PermissionExistsParams{TenantID: tenant, Name: p})
		if err != nil {
			return err
		}
		if !ok && !a.want[object{tenant, directory.KindPermission, p}] {
			a.problem("role %s in %s: the permission %q does not exist", r.ID, tenant, p)
		}
	}
	return a.object(object{tenant, directory.KindRole, r.ID}, r.Adopt, func(exists bool) error {
		if exists {
			if _, err := a.q.UpdateRole(a.ctx, dbgen.UpdateRoleParams{TenantID: tenant, ID: r.ID, Name: r.Name}); err != nil {
				return err
			}
			if err := a.q.ClearRolePermissions(a.ctx, dbgen.ClearRolePermissionsParams{TenantID: tenant, RoleID: r.ID}); err != nil {
				return err
			}
		} else if err := a.q.CreateRole(a.ctx, dbgen.CreateRoleParams{TenantID: tenant, ID: r.ID, Name: r.Name}); err != nil {
			return err
		}
		for _, p := range slices.Compact(slices.Sorted(slices.Values(r.Permissions))) {
			if ok, _ := a.q.PermissionExists(a.ctx, dbgen.PermissionExistsParams{TenantID: tenant, Name: p}); !ok && !strings.HasPrefix(p, directory.ManagementPrefix) {
				continue // reported as a problem above
			}
			if err := a.q.AddRolePermission(a.ctx, dbgen.AddRolePermissionParams{TenantID: tenant, RoleID: r.ID, Permission: p}); err != nil {
				return fmt.Errorf("permission %q: %w", p, err)
			}
		}
		return nil
	})
}

func (a *applier) client(tenant string, c Client) error {
	for _, r := range c.Roles {
		if _, err := a.q.GetRole(a.ctx, dbgen.GetRoleParams{TenantID: tenant, ID: r}); errors.Is(err, pgx.ErrNoRows) {
			a.problem("client %s in %s: the role %q does not exist", c.ID, tenant, r)
		} else if err != nil {
			return err
		}
	}
	normal, err := c.Normalized()
	if err != nil {
		return err
	}
	if c.BackchannelLogoutURI != "" {
		if err := egress.CheckURL(c.BackchannelLogoutURI, egress.Options{Policy: a.outbound}); err != nil {
			a.problem("client %s in %s: backchannel_logout_uri is not allowed for outgoing requests (%s): it needs https and a public host, or an entry in TUGRA_OUTBOUND_ALLOWED_HOSTS", c.ID, tenant, egress.ClassOf(err))
		}
	}
	c.Client = normal
	grants := c.Grants
	if err := a.loginClient(tenant, c); err != nil {
		return err
	}
	return a.object(object{tenant, directory.KindClient, c.ID}, c.Adopt, func(exists bool) error {
		// A public client can have no secrets and roles, so they go before it becomes public.
		if exists && c.Public {
			if err := a.clearClient(tenant, c.ID); err != nil {
				return err
			}
		}
		if exists {
			_, err := a.q.UpdateClient(a.ctx, dbgen.UpdateClientParams{
				TenantID: tenant, ID: c.ID, Name: c.Name, Public: c.Public, Grants: grants,
				ManagementApi: c.ManagementAPI, Audience: c.Audience, Disabled: c.Disabled,
				RedirectUris: c.RedirectURIs, PostLogoutRedirectUris: c.PostLogoutRedirectURIs, Scopes: c.Scopes,
				LoginUrl: c.LoginURL, LoginClient: c.LoginClient,
				BackchannelLogoutUri: c.BackchannelLogoutURI, BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
				RequireConsent: c.RequireConsent,
			})
			if err != nil {
				return err
			}
		} else {
			err := a.q.CreateClient(a.ctx, dbgen.CreateClientParams{
				TenantID: tenant, ID: c.ID, Name: c.Name, Public: c.Public, Grants: grants,
				ManagementApi: c.ManagementAPI, Audience: c.Audience, Disabled: c.Disabled,
				RedirectUris: c.RedirectURIs, PostLogoutRedirectUris: c.PostLogoutRedirectURIs, Scopes: c.Scopes,
				LoginUrl: c.LoginURL, LoginClient: c.LoginClient,
				BackchannelLogoutUri: c.BackchannelLogoutURI, BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
				RequireConsent: c.RequireConsent,
			})
			if err != nil {
				return err
			}
		}
		if c.Public {
			return nil
		}
		return a.clientAccess(tenant, c)
	})
}

// loginClient checks that the login client of c is a confidential client of the
// tenant: one that the file defines, or one that exists already.
func (a *applier) loginClient(tenant string, c Client) error {
	if c.LoginClient == "" {
		return nil
	}
	if i := slices.IndexFunc(a.fileClients(tenant), func(o Client) bool { return o.ID == c.LoginClient }); i >= 0 {
		return nil // the file defines it, and parsing checked that it is confidential
	}
	public, err := a.q.ClientIsPublic(a.ctx, dbgen.ClientIsPublicParams{TenantID: tenant, ID: c.LoginClient})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		a.problem("client %s in %s: the login client %q does not exist", c.ID, tenant, c.LoginClient)
	case err != nil:
		return err
	case public:
		a.problem("client %s in %s: the login client %q is a public client", c.ID, tenant, c.LoginClient)
	}
	return nil
}

// fileClients returns the clients that the file defines in the tenant.
func (a *applier) fileClients(tenant string) []Client {
	if tenant == systemRealm {
		return a.file.System.Clients
	}
	for _, t := range a.file.Tenants {
		if t.ID == tenant {
			return t.Clients
		}
	}
	return nil
}

// clearClient removes the secrets and roles of a client.
func (a *applier) clearClient(tenant, id string) error {
	secrets, err := a.q.ClientSecrets(a.ctx, dbgen.ClientSecretsParams{TenantID: tenant, ClientID: id})
	if err != nil {
		return err
	}
	for _, s := range secrets {
		if _, err := a.q.RemoveClientSecret(a.ctx, dbgen.RemoveClientSecretParams{TenantID: tenant, ClientID: id, Slot: s.Slot}); err != nil {
			return err
		}
	}
	roles, err := a.q.ClientRoles(a.ctx, dbgen.ClientRolesParams{TenantID: tenant, ClientID: id})
	if err != nil {
		return err
	}
	for _, r := range roles {
		if _, err := a.q.RemoveClientRole(a.ctx, dbgen.RemoveClientRoleParams{TenantID: tenant, ClientID: id, RoleID: r}); err != nil {
			return err
		}
	}
	return nil
}

// clientAccess makes the secrets and roles of a client the ones of the file.
func (a *applier) clientAccess(tenant string, c Client) error {
	wanted := make([][]byte, len(c.Secrets))
	for i, s := range c.Secrets {
		h := sha256.Sum256([]byte(s.Reveal()))
		wanted[i] = h[:]
	}
	have, err := a.q.ClientSecrets(a.ctx, dbgen.ClientSecretsParams{TenantID: tenant, ClientID: c.ID})
	if err != nil {
		return err
	}
	same := len(have) == len(wanted)
	for _, h := range have {
		same = same && slices.ContainsFunc(wanted, func(w []byte) bool { return bytes.Equal(w, h.Hash) })
	}
	if !same {
		for _, h := range have {
			if _, err := a.q.RemoveClientSecret(a.ctx, dbgen.RemoveClientSecretParams{TenantID: tenant, ClientID: c.ID, Slot: h.Slot}); err != nil {
				return err
			}
		}
		for i, h := range wanted {
			err := a.q.AddClientSecret(a.ctx, dbgen.AddClientSecretParams{TenantID: tenant, ClientID: c.ID, Slot: int16(i + 1), Hash: h})
			if err != nil {
				return err
			}
		}
	}
	current, err := a.q.ClientRoles(a.ctx, dbgen.ClientRolesParams{TenantID: tenant, ClientID: c.ID})
	if err != nil {
		return err
	}
	for _, r := range current {
		if !slices.Contains(c.Roles, r) {
			if _, err := a.q.RemoveClientRole(a.ctx, dbgen.RemoveClientRoleParams{TenantID: tenant, ClientID: c.ID, RoleID: r}); err != nil {
				return err
			}
		}
	}
	for _, r := range c.Roles {
		if ok, _ := a.q.GetRole(a.ctx, dbgen.GetRoleParams{TenantID: tenant, ID: r}); ok.ID == "" {
			continue // reported as a problem
		}
		if err := a.q.AssignClientRole(a.ctx, dbgen.AssignClientRoleParams{TenantID: tenant, ClientID: c.ID, RoleID: r}); err != nil {
			return err
		}
	}
	return nil
}

// defineSMTP writes an smtp block, if there is one.
func (a *applier) defineSMTP(tenant string, block *SMTP) error {
	if block == nil {
		return nil
	}
	a.want[object{tenant, kindSMTP, tenant}] = true
	s := block.Settings
	s.Password = block.Password.Reveal()
	action, err := a.smtp.Define(a.ctx, a.q, tenant, s)
	if err != nil {
		return fmt.Errorf("smtp of %s: %w", tenant, err)
	}
	if action != "" {
		a.changes = append(a.changes, Change{Tenant: tenant, Kind: kindSMTP, ID: tenant, Action: action})
	}
	return nil
}

// releaseSMTP unlocks the SMTP settings whose block left the file. They stay.
func (a *applier) releaseSMTP() error {
	locked, err := a.q.LockedSMTPSettings(a.ctx)
	if err != nil {
		return err
	}
	for _, tenant := range locked {
		if a.want[object{tenant, kindSMTP, tenant}] {
			continue
		}
		if err := a.q.UnlockSMTPSettings(a.ctx, tenant); err != nil {
			return err
		}
		a.changes = append(a.changes, Change{Tenant: tenant, Kind: kindSMTP, ID: tenant, Action: "released"})
	}
	return nil
}

// defineIdentityProviders writes the identity_providers blocks of a tenant.
func (a *applier) defineIdentityProviders(t Tenant) error {
	for _, p := range t.IdentityProviders {
		a.want[object{t.ID, kindIdentityProvider, p.Provider}] = true
		cfg := idpstore.Config{Provider: p.Provider, ClientID: p.ClientID, Enabled: p.Enabled, AllowSignUp: p.AllowSignUp, AdditionalClientIDs: p.AdditionalClientIDs, DefaultRoles: p.DefaultRoles, AllowedDomains: p.AllowedDomains, TeamID: p.TeamID, KeyID: p.KeyID,
			Issuer: p.Issuer, Scopes: p.Scopes, ButtonLabel: p.ButtonLabel, LinkByEmail: p.LinkByEmail, EmailTrust: p.EmailTrust, SAML: p.SAML,
			MicrosoftTenant: p.MicrosoftTenant}
		if p.Provider != idpstore.Apple {
			cfg.ClientSecret = []byte(p.Secret.Reveal())
		} else {
			cfg.PrivateKey = []byte(p.Secret.Reveal())
		}
		action, err := a.idps.Define(a.ctx, a.q, t.ID, cfg)
		if err != nil {
			return fmt.Errorf("identity provider %s of %s: %w", p.Provider, t.ID, err)
		}
		if action != "" {
			a.changes = append(a.changes, Change{Tenant: t.ID, Kind: kindIdentityProvider, ID: p.Provider, Action: action})
		}
	}
	return nil
}

// releaseIdentityProviders unlocks the providers whose block left the file. They stay.
func (a *applier) releaseIdentityProviders() error {
	locked, err := idpstore.Locked(a.ctx, a.q)
	if err != nil {
		return err
	}
	for _, ref := range locked {
		if a.want[object{ref.Tenant, kindIdentityProvider, ref.Provider}] {
			continue
		}
		if err := idpstore.Release(a.ctx, a.q, ref); err != nil {
			return err
		}
		a.changes = append(a.changes, Change{Tenant: ref.Tenant, Kind: kindIdentityProvider, ID: ref.Provider, Action: "released"})
	}
	return nil
}

// release lets go of the objects that the file owned and no longer mentions.
// They are not touched. Their digest is what they are now, so that putting
// them back into the file claims them only if nobody changed them meanwhile.
func (a *applier) release() error {
	owned, err := a.q.OwnedConfigObjects(a.ctx)
	if err != nil {
		return err
	}
	for _, row := range owned {
		o := object{row.TenantID, row.Kind, row.ID}
		if a.want[o] {
			continue
		}
		if o.kind == directory.KindSettings {
			// The settings stay as they are. There is no digest to keep: the
			// settings of the system realm exist always.
			if err := a.q.DeleteConfigObject(a.ctx, dbgen.DeleteConfigObjectParams{TenantID: o.tenant, Kind: o.kind, ID: o.id}); err != nil {
				return err
			}
			a.changes = append(a.changes, Change{Tenant: o.tenant, Kind: o.kind, ID: o.id, Action: "released"})
			continue
		}
		sum, exists, err := a.digest(o)
		if err != nil {
			return err
		}
		if !exists { // deleted behind the back of Tugra
			if err := a.q.DeleteConfigObject(a.ctx, dbgen.DeleteConfigObjectParams{TenantID: o.tenant, Kind: o.kind, ID: o.id}); err != nil {
				return err
			}
			continue
		}
		err = a.q.SetConfigObject(a.ctx, dbgen.SetConfigObjectParams{TenantID: o.tenant, Kind: o.kind, ID: o.id, State: "released", Digest: sum})
		if err != nil {
			return err
		}
		a.changes = append(a.changes, Change{Tenant: o.tenant, Kind: o.kind, ID: o.id, Action: "released"})
	}
	return nil
}

// digest summarises everything of an object that the file can define, so that
// a change from anywhere shows. It reports whether the object exists.
func (a *applier) digest(o object) ([]byte, bool, error) {
	h := sha256.New()
	field := func(v ...any) { _, _ = fmt.Fprintf(h, "%q\n", fmt.Sprint(v...)) }
	switch o.kind {
	case directory.KindTenant:
		t, err := a.q.GetTenant(a.ctx, o.id)
		if err != nil {
			return nil, false, notFound(err)
		}
		s, err := a.q.TenantSettings(a.ctx, o.id)
		if err != nil {
			return nil, false, err
		}
		field(t.Name, s.RefreshIdleSeconds, s.RefreshMaxSeconds, s.SsoIdleSeconds, s.SsoMaxSeconds, s.TokenMetadataClaims)
		b, err := a.q.TenantBranding(a.ctx, o.id)
		if err != nil {
			return nil, false, err
		}
		// Left out when empty, so the digests of tenants without it stay.
		if b.PageTitle != "" || b.Logo != "" {
			field(b.PageTitle, b.Logo)
		}
		// Left out when off, for the same reason.
		if s.MfaPolicy != string(directory.MFAOff) {
			field("mfa", s.MfaPolicy)
		}
		// Left out when on, for the same reason.
		if s.SecurityNotices != string(directory.NoticesOn) {
			field("security_notices", s.SecurityNotices)
		}
		if s.AccountPage != string(directory.AccountPageOn) {
			field("account_page", s.AccountPage)
		}
		// Left out at the default, for the same reason.
		if s.TokenClaims != string(directory.TokenClaimsFull) {
			field("token_claims", s.TokenClaims)
		}
		// Left out at the default, for the same reason.
		if s.PersonalAccessTokens != string(directory.PersonalTokensOff) {
			field("personal_access_tokens", s.PersonalAccessTokens)
		}
		if int(s.PersonalAccessTokenMaxDays) != directory.DefaultPersonalTokenMaxDays {
			field("personal_access_token_max_days", s.PersonalAccessTokenMaxDays)
		}
		// A constant, not the value: only "keep" differs from the default.
		if s.PersonalAccessTokenPasswordChange != string(directory.PersonalTokenRevoke) {
			field("personal_access_token_revocation", "keep")
		}
		// Left out when off, for the same reason.
		if s.SuspiciousSignIn != string(directory.SuspiciousOff) {
			field("suspicious_sign_in", s.SuspiciousSignIn)
		}
		// Left out at the default, for the same reason.
		if s.DefaultLocale != i18n.Default {
			field("default_locale", s.DefaultLocale)
		}
		// Left out when off, for the same reason.
		if s.ScimEmailVerified != string(directory.SCIMEmailVerifiedOff) {
			field("scim_email_verified", s.ScimEmailVerified)
		}
		// Left out at the default, for the same reason.
		if ttl := time.Duration(s.InvitationTtlSeconds) * time.Second; ttl != directory.DefaultSettings.InvitationTTL {
			field("invitation_ttl", s.InvitationTtlSeconds)
		}
	case directory.KindPermission:
		ok, err := a.q.PermissionExists(a.ctx, dbgen.PermissionExistsParams{TenantID: o.tenant, Name: o.id})
		if err != nil || !ok {
			return nil, false, err
		}
		field(o.id)
	case directory.KindRole:
		r, err := a.q.GetRole(a.ctx, dbgen.GetRoleParams{TenantID: o.tenant, ID: o.id})
		if err != nil {
			return nil, false, notFound(err)
		}
		perms, err := a.q.RolePermissions(a.ctx, dbgen.RolePermissionsParams{TenantID: o.tenant, RoleID: o.id})
		if err != nil {
			return nil, false, err
		}
		field(r.Name, perms)
	case directory.KindClient:
		c, err := a.q.GetClient(a.ctx, dbgen.GetClientParams{TenantID: o.tenant, ID: o.id})
		if err != nil {
			return nil, false, notFound(err)
		}
		secrets, err := a.q.ClientSecrets(a.ctx, dbgen.ClientSecretsParams{TenantID: o.tenant, ClientID: o.id})
		if err != nil {
			return nil, false, err
		}
		hashes := make([]string, len(secrets))
		for i, s := range secrets {
			hashes[i] = fmt.Sprintf("%x", s.Hash)
		}
		slices.Sort(hashes)
		roles, err := a.q.ClientRoles(a.ctx, dbgen.ClientRolesParams{TenantID: o.tenant, ClientID: o.id})
		if err != nil {
			return nil, false, err
		}
		grants := slices.Sorted(slices.Values(c.Grants))
		field(c.Name, c.Public, grants, c.ManagementApi, c.Audience, c.Disabled, hashes, roles,
			slices.Sorted(slices.Values(c.RedirectUris)), slices.Sorted(slices.Values(c.PostLogoutRedirectUris)),
			slices.Sorted(slices.Values(c.Scopes)), c.LoginUrl, c.LoginClient)
		// Left out when not set, so the digests of clients without it stay.
		if c.BackchannelLogoutUri != "" || c.BackchannelLogoutSessionRequired {
			field("backchannel_logout", c.BackchannelLogoutUri, c.BackchannelLogoutSessionRequired)
		}
		if c.RequireConsent {
			field("require_consent", c.RequireConsent)
		}
	}
	return h.Sum(nil), true, nil
}

// notFound turns a missing row into "does not exist".
func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	return err
}
