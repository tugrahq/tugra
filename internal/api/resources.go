package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/invitation"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/totp"
)

const (
	usersRead, usersWrite       = "tugra:users:read", "tugra:users:write"
	rolesRead, rolesWrite       = "tugra:roles:read", "tugra:roles:write"
	clientsRead, clientsWrite   = "tugra:clients:read", "tugra:clients:write"
	settingsRead, settingsWrite = "tugra:settings:read", "tugra:settings:write"
	auditRead                   = "tugra:audit:read"
)

func (a *API) routes() []route {
	const (
		tenants     = "/tenants"
		tenant      = "/tenants/{tenant}"
		users       = tenant + "/users"
		user        = users + "/{user}"
		roles       = tenant + "/roles"
		role        = roles + "/{role}"
		sessions    = user + "/sessions"
		invitations = tenant + "/invitations"
		invitee     = invitations + "/{user}"
		permissions = tenant + "/permissions"
		clients     = tenant + "/clients"
		auditEvents = tenant + "/audit-events"
		client      = clients + "/{client}"
	)
	created, ok := 201, 200
	return []route{
		{method: "GET", path: "/me", tag: "Caller", summary: "Read who the token is and what it may do; any management token, no permission", response: meBody{}, status: ok, self: true, handle: getMe},

		{method: "GET", path: "/me/tokens", tag: "Caller", summary: "List the personal access tokens of the caller, a user of a tenant; not for a client, the system realm or a personal access token", response: tokenList{}, status: ok, self: true, handle: listOwnTokens},
		{method: "POST", path: "/me/tokens", tag: "Caller", summary: "Make a personal access token; the answer holds it once, and only its hash is stored. The tenant must allow tokens (personal_access_tokens on). Not for a client, the system realm or a personal access token", request: tokenInput{}, response: tokenCreated{}, status: created, self: true, limited: true, audit: "pat.create", handle: createOwnToken},
		{method: "DELETE", path: "/me/tokens/{token}", tag: "Caller", summary: "Revoke a personal access token of the caller", status: 204, self: true, audit: "pat.revoke", handle: deleteOwnToken},

		{method: "GET", path: tenants, permission: settingsRead, tag: "Tenants", summary: "List tenants (system only)", response: tenantList{}, status: ok, paged: true, handle: listTenants},
		{method: "POST", path: tenants, permission: settingsWrite, tag: "Tenants", summary: "Create a tenant (system only)", request: tenantInput{}, response: tenantBody{}, status: created, audit: "tenant.create", handle: createTenant},
		{method: "GET", path: tenant, permission: settingsRead, tag: "Tenants", summary: "Read a tenant", response: tenantBody{}, status: ok, handle: getTenant},
		{method: "POST", path: tenant + "/signing-keys/rotate", permission: settingsWrite, tag: "Tenants", summary: "Rotate the signing key of a tenant or of the system realm (system only)", status: 204, systemOnly: true, audit: "key.rotate", handle: rotateSigningKey},

		{method: "GET", path: tenant + "/settings", permission: settingsRead, tag: "Settings", summary: "Read the settings of a tenant", response: settingsBody{}, status: ok, handle: getSettings},
		{method: "PUT", path: tenant + "/settings", permission: settingsWrite, tag: "Settings", summary: "Replace the settings of a tenant", request: settingsBody{}, response: settingsBody{}, status: ok, audit: "settings.update", handle: putSettings},

		{method: "GET", path: tenant + "/smtp", permission: settingsRead, tag: "SMTP", summary: "Read the SMTP settings of a tenant; system is the server of tenants without their own", response: smtpBody{}, status: ok, handle: getSMTP},
		{method: "PUT", path: tenant + "/smtp", permission: settingsWrite, fullRights: true, tag: "SMTP", summary: "Replace the SMTP settings of a tenant", request: smtpInput{}, response: smtpBody{}, status: ok, audit: "smtp.update", handle: putSMTP},
		{method: "DELETE", path: tenant + "/smtp", permission: settingsWrite, fullRights: true, tag: "SMTP", summary: "Remove the SMTP settings of a tenant, so that those of the system apply", status: 204, audit: "smtp.update", handle: deleteSMTP},
		{method: "POST", path: tenant + "/smtp/test", permission: settingsWrite, tag: "SMTP", summary: "Send a test message with the settings that apply to a tenant", request: smtpTestBody{}, status: 204, sends: true, audit: "smtp.test", handle: testSMTP},

		{method: "GET", path: tenant + "/sms", permission: settingsRead, tag: "SMS", summary: "Read the SMS webhook of the installation (system only); 404 without one, which turns phone verification off", response: smsBody{}, status: ok, systemOnly: true, handle: getSMS},
		{method: "PUT", path: tenant + "/sms", permission: settingsWrite, tag: "SMS", summary: "Replace the SMS webhook of the installation (system only), which turns phone verification on", request: smsInput{}, response: smsBody{}, status: ok, systemOnly: true, audit: "sms.update", handle: putSMS},
		{method: "DELETE", path: tenant + "/sms", permission: settingsWrite, tag: "SMS", summary: "Remove the SMS webhook of the installation (system only), which turns phone verification off", status: 204, systemOnly: true, audit: "sms.update", handle: deleteSMS},
		{method: "POST", path: tenant + "/sms/test", permission: settingsWrite, tag: "SMS", summary: "Send a test message to one number through the SMS webhook (system only)", request: smsTestBody{}, status: 204, sends: true, systemOnly: true, audit: "sms.test", handle: testSMS},
		{method: "GET", path: tenant + "/ldap", permission: settingsRead, tag: "LDAP", summary: "Read the LDAP or Active Directory settings of a tenant; the system realm has none", response: ldapBody{}, status: ok, handle: getLDAP},
		{method: "PUT", path: tenant + "/ldap", permission: settingsWrite, fullRights: true, tag: "LDAP", summary: "Create or replace the LDAP or Active Directory settings of a tenant", request: ldapInput{}, response: ldapBody{}, status: ok, audit: "ldap.update", handle: putLDAP},
		{method: "DELETE", path: tenant + "/ldap", permission: settingsWrite, fullRights: true, tag: "LDAP", summary: "Remove the LDAP settings of a tenant", status: 204, audit: "ldap.update", handle: deleteLDAP},
		{method: "POST", path: tenant + "/ldap/test", permission: settingsWrite, tag: "LDAP", summary: "Connect to the LDAP server of a tenant, bind as the service account and, with a login, search for it; never binds as a person", request: ldapTestInput{}, response: ldapTestBody{}, status: ok, audit: "ldap.test", handle: testLDAP},

		{method: "GET", path: tenant + "/saml-clients", permission: clientsRead, tag: "SAML clients", summary: "List the applications that sign in with SAML 2.0 (Tugra is their identity provider); the system realm has none", response: samlClientList{}, status: ok, paged: true, handle: listSAMLClients},
		{method: "POST", path: tenant + "/saml-clients", permission: clientsWrite, tag: "SAML clients", summary: "Register an application that signs in with SAML 2.0, from metadata (a fetched address or pasted XML) or by hand; the first one of a tenant makes its signing key", request: samlClientCreate{}, response: samlClientBody{}, status: created, audit: "saml_client.create", handle: createSAMLClient},
		{method: "GET", path: tenant + "/saml-clients/{client}", permission: clientsRead, tag: "SAML clients", summary: "Read a SAML client with the values that the application needs from Tugra", response: samlClientBody{}, status: ok, handle: getSAMLClient},
		{method: "PUT", path: tenant + "/saml-clients/{client}", permission: clientsWrite, tag: "SAML clients", summary: "Replace the settings of a SAML client; metadata is read now and never again by itself, so an address or an entity id changes only by this call", request: samlClientInput{}, response: samlClientBody{}, status: ok, audit: "saml_client.update", handle: putSAMLClient},
		{method: "DELETE", path: tenant + "/saml-clients/{client}", permission: clientsWrite, tag: "SAML clients", summary: "Remove a SAML client", status: 204, audit: "saml_client.delete", handle: deleteSAMLClient},
		{method: "GET", path: tenant + "/saml-signing-keys", permission: settingsRead, tag: "SAML clients", summary: "List the SAML signing certificates of a tenant: the active one, the prepared one and the retired ones that are still published", response: samlKeyList{}, status: ok, handle: listSAMLKeys},
		{method: "POST", path: tenant + "/saml-signing-keys/prepare", permission: settingsWrite, tag: "SAML clients", summary: "Make the next signing key and publish it in the metadata; it signs nothing until it is activated", request: samlPrepareInput{}, response: samlKeyBody{}, status: created, audit: "saml_key.prepare", handle: prepareSAMLKey},
		{method: "POST", path: tenant + "/saml-signing-keys/activate", permission: settingsWrite, tag: "SAML clients", summary: "Make the prepared key the one that signs; refused until it has been published for the days it was prepared with", status: 204, audit: "saml_key.activate", handle: activateSAMLKey},
		{method: "DELETE", path: tenant + "/saml-signing-keys/prepared", permission: settingsWrite, tag: "SAML clients", summary: "Delete the prepared key, which has signed nothing", status: 204, audit: "saml_key.drop", handle: dropSAMLKey},

		{method: "GET", path: tenant + "/identity-providers", permission: settingsRead, tag: "Identity providers", summary: "List the identity providers (Google, Apple and generic OpenID Connect) that have settings in a tenant; the system realm has none", response: identityProviderList{}, status: ok, handle: listIdentityProviders},
		{method: "GET", path: tenant + "/identity-providers/{provider}", permission: settingsRead, tag: "Identity providers", summary: "Read the settings of an identity provider of a tenant", response: identityProviderBody{}, status: ok, handle: getIdentityProvider},
		{method: "PUT", path: tenant + "/identity-providers/{provider}", permission: settingsWrite, fullRights: true, tag: "Identity providers", summary: "Create or replace the settings of an identity provider of a tenant", request: identityProviderInput{}, response: identityProviderBody{}, status: ok, audit: "idp.update", handle: putIdentityProvider},
		{method: "POST", path: tenant + "/identity-providers/{provider}/test", permission: settingsWrite, tag: "Identity providers", summary: "Fetch the discovery document and the keys of a generic OpenID Connect provider and say whether they are usable", response: identityProviderTest{}, status: ok, audit: "idp.test", handle: testIdentityProvider},
		{method: "DELETE", path: tenant + "/identity-providers/{provider}", permission: settingsWrite, fullRights: true, tag: "Identity providers", summary: "Remove the settings of an identity provider of a tenant", status: 204, audit: "idp.update", handle: deleteIdentityProvider},

		{method: "GET", path: users, permission: usersRead, cursor: "uuid_or_empty", tag: "Users", summary: "List users, or search them with q", response: userList{}, status: ok, paged: true, searches: true, handle: listUsers},
		{method: "POST", path: users, permission: usersWrite, tag: "Users", summary: "Create a user", request: createUserBody{}, response: userBody{}, status: created, audit: "user.create", handle: createUser},
		{method: "GET", path: user, permission: usersRead, tag: "Users", summary: "Read a user with their roles", response: userBody{}, status: ok, handle: getUser},
		{method: "PUT", path: user, permission: usersWrite, tag: "Users", summary: "Replace the profile of a user", request: profileBody{}, response: userBody{}, status: ok, guarded: true, audit: "user.update", handle: putUser},
		{method: "DELETE", path: user, permission: usersWrite, tag: "Users", summary: "Delete a user, removing their personal data", status: 204, guarded: true, audit: "user.delete", handle: deleteUser},
		{method: "PUT", path: user + "/state", permission: usersWrite, tag: "Users", summary: "Activate or suspend a user", request: stateBody{}, status: 204, guarded: true, audit: "user.state_set", handle: putUserState},
		{method: "PUT", path: user + "/password", permission: usersWrite, tag: "Users", summary: "Set the password of a user, which ends their sessions", request: passwordBody{}, status: 204, guarded: true, audit: "user.password_set", handle: putUserPassword},
		{method: "POST", path: user + "/email-verification", permission: usersWrite, tag: "Users", summary: "Send a user a link that verifies their email address", status: 204, limited: true, audit: "user.email_verify_request", handle: sendEmailVerification},
		{method: "PUT", path: user + "/email-verified", permission: usersWrite, tag: "Users", summary: "Mark the email address of a user as verified, without a message", status: 204, guarded: true, audit: "user.email_verify", handle: markEmailVerified},
		{method: "PUT", path: user + "/phone", permission: usersWrite, tag: "Users", summary: "Set the phone number of a user; a new number is not verified, and the code and messages for the old one end", request: phoneInput{}, response: phoneBody{}, status: ok, guarded: true, audit: "user.phone_set", handle: putPhone},
		{method: "DELETE", path: user + "/phone", permission: usersWrite, tag: "Users", summary: "Remove the phone number of a user; 404 if there is none", status: 204, guarded: true, audit: "user.phone_remove", handle: deletePhone},
		{method: "POST", path: user + "/phone/verification", permission: usersWrite, tag: "Users", summary: "Send a user a code at their phone number, which they type on the account page; the answer is the same for a number that another user has verified", status: 204, limited: true, audit: "user.phone_verify_request", handle: sendPhoneVerification},
		{method: "PUT", path: user + "/roles/{role}", permission: usersWrite, tag: "Users", summary: "Give a user a role", status: 204, guarded: true, audit: "user.role_assign", handle: assignUserRole},
		{method: "DELETE", path: user + "/roles/{role}", permission: usersWrite, tag: "Users", summary: "Take a role away from a user", status: 204, guarded: true, audit: "user.role_remove", handle: removeUserRole},
		{method: "DELETE", path: user + "/mfa", permission: usersWrite, tag: "Users", summary: "Reset the second factor of a user: removes the authenticator app and every passkey, and ends their sessions; not for users of the system realm", status: 204, guarded: true, audit: "user.mfa_reset", handle: resetMFA},
		{method: "DELETE", path: user + "/mfa/recovery-codes", permission: usersWrite, tag: "Users", summary: "Delete the recovery codes of a user, who can make new ones with their password and a code; the second factor stays; 404 if the user has none; not for users of the system realm", status: 204, guarded: true, audit: "user.mfa_recovery_reset", handle: resetRecoveryCodes},
		{method: "POST", path: user + "/mfa/enrolment-code", permission: usersWrite, tag: "Users", summary: "Issue a one-time code, shown once, that lets a user without a second factor set up the first one while the tenant requires it; it works for 10 minutes; not for users of the system realm", response: enrolmentCodeBody{}, status: created, guarded: true, audit: "user.mfa_enrol_code_issue", handle: issueEnrolmentCode},
		{method: "GET", path: user + "/identities", permission: usersRead, tag: "Users", summary: "List the identities (accounts at Google or Apple) that are linked to a user", response: identityList{}, status: ok, handle: listIdentities},
		{method: "DELETE", path: user + "/identities/{identity}", permission: usersWrite, tag: "Users", summary: "Unlink an identity from a user; refused for the last way to sign in (last_sign_in_method). Sessions stay", status: 204, guarded: true, audit: "identity.unlink", handle: unlinkIdentity},
		{method: "GET", path: user + "/passkeys", permission: usersRead, tag: "Users", summary: "List the passkeys of a user: name, dates and flags, never key material", response: passkeyList{}, status: ok, handle: listPasskeys},
		{method: "DELETE", path: user + "/passkeys/{passkey}", permission: usersWrite, tag: "Users", summary: "Remove a passkey of a user, for example a lost device. Sessions stay", status: 204, guarded: true, audit: "passkey.remove", handle: removePasskey},
		{method: "GET", path: sessions, permission: usersRead, cursor: "uuid_or_empty", tag: "Users", summary: "List the open sessions of a user", response: sessionList{}, status: ok, paged: true, handle: listSessions},
		{method: "DELETE", path: sessions + "/{session}", permission: usersWrite, tag: "Users", summary: "End a session of a user; a single sign-on session ends with its client sessions", status: 204, guarded: true, audit: "session.end", handle: endSession},
		{method: "DELETE", path: sessions, permission: usersWrite, tag: "Users", summary: "End every session of a user", status: 204, guarded: true, audit: "session.end", handle: endAllSessions},
		{method: "GET", path: user + "/consents", permission: usersRead, tag: "Users", summary: "List the applications that a user consented to, and the scopes granted to each", response: consentList{}, status: ok, handle: listConsents},
		{method: "DELETE", path: user + "/consents/{client}", permission: usersWrite, tag: "Users", summary: "Revoke the consent of a user for a client, which ends the sessions of the user at that client; 404 without a consent", status: 204, guarded: true, audit: "consent.revoke", handle: revokeConsent},

		{method: "GET", path: user + "/tokens", permission: usersRead, tag: "Users", summary: "List the personal access tokens of a user; the secrets are never returned", response: tokenList{}, status: ok, handle: listUserTokens},
		{method: "DELETE", path: user + "/tokens/{token}", permission: usersWrite, tag: "Users", summary: "Revoke a personal access token of a user", status: 204, audit: "pat.revoke", handle: revokeUserToken},

		{method: "GET", path: invitations, permission: usersRead, cursor: "uuid_or_empty", tag: "Invitations", summary: "List the invitations whose link still works", response: invitationList{}, status: ok, paged: true, handle: listInvitations},
		{method: "POST", path: invitations, permission: usersWrite, tag: "Invitations", summary: "Invite a person by email; the answer is the same if the address belongs to a user already", request: invitationInput{}, status: 204, guarded: true, limited: true, audit: "invitation.create", handle: createInvitation},
		{method: "POST", path: invitee + "/resend", permission: usersWrite, tag: "Invitations", summary: "Send an invited user a new link, which ends the older ones", status: 204, guarded: true, limited: true, audit: "invitation.resend", handle: resendInvitation},
		{method: "DELETE", path: invitee, permission: usersWrite, tag: "Invitations", summary: "Revoke an invitation; the user stays invited", status: 204, guarded: true, audit: "invitation.revoke", handle: revokeInvitation},

		{method: "GET", path: roles, permission: rolesRead, tag: "Roles", summary: "List roles with their permissions", response: roleList{}, status: ok, paged: true, handle: listRoles},
		{method: "POST", path: roles, permission: rolesWrite, tag: "Roles", summary: "Create a role", request: roleInput{}, response: roleBody{}, status: created, guarded: true, audit: "role.create", handle: createRole},
		{method: "GET", path: role, permission: rolesRead, tag: "Roles", summary: "Read a role", response: roleBody{}, status: ok, handle: getRole},
		{method: "PUT", path: role, permission: rolesWrite, tag: "Roles", summary: "Replace the name and permissions of a role", request: updateRoleBody{}, response: roleBody{}, status: ok, guarded: true, audit: "role.update", handle: putRole},
		{method: "DELETE", path: role, permission: rolesWrite, tag: "Roles", summary: "Delete a role, taking it from its users and clients", status: 204, guarded: true, audit: "role.delete", handle: deleteRole},

		{method: "GET", path: permissions, permission: rolesRead, tag: "Permissions", summary: "List application permissions", response: permissionList{}, status: ok, paged: true, handle: listPermissions},
		{method: "POST", path: permissions, permission: rolesWrite, tag: "Permissions", summary: "Create an application permission", request: permissionInput{}, response: permissionBody{}, status: created, audit: "permission.create", handle: createPermission},
		{method: "DELETE", path: permissions + "/{permission}", permission: rolesWrite, tag: "Permissions", summary: "Delete a permission, taking it from the roles that hold it", status: 204, audit: "permission.delete", handle: deletePermission},

		{method: "GET", path: clients, permission: clientsRead, tag: "Clients", summary: "List clients", response: clientList{}, status: ok, paged: true, handle: listClients},

		{method: "GET", path: auditEvents, permission: auditRead, cursor: "event_id", tag: "Audit", summary: "List the audit events of a tenant or of the system realm, newest first, with filters", response: auditEventList{}, status: ok, paged: true, filters: auditFilters, handle: listAuditEvents},
		{method: "POST", path: clients, permission: clientsWrite, tag: "Clients", summary: "Create a client", request: createClientBody{}, response: clientBody{}, status: created, guarded: true, audit: "client.create", handle: createClient},
		{method: "GET", path: client, permission: clientsRead, tag: "Clients", summary: "Read a client with its roles", response: clientBody{}, status: ok, handle: getClient},
		{method: "PUT", path: client, permission: clientsWrite, tag: "Clients", summary: "Replace the settings of a client", request: updateClientBody{}, response: clientBody{}, status: ok, guarded: true, audit: "client.update", handle: putClient},
		{method: "DELETE", path: client, permission: clientsWrite, tag: "Clients", summary: "Delete a client", status: 204, guarded: true, audit: "client.delete", handle: deleteClient},
		{method: "POST", path: client + "/secrets", permission: clientsWrite, tag: "Clients", summary: "Add a secret to a client", response: secretBody{}, status: created, guarded: true, audit: "client.secret_add", handle: addClientSecret},
		{method: "DELETE", path: client + "/secrets/{slot}", permission: clientsWrite, tag: "Clients", summary: "Remove a secret of a client", status: 204, guarded: true, audit: "client.secret_remove", handle: removeClientSecret},
		{method: "PUT", path: client + "/roles/{role}", permission: clientsWrite, tag: "Clients", summary: "Give a client a role", status: 204, guarded: true, audit: "client.role_assign", handle: assignClientRole},
		{method: "DELETE", path: client + "/roles/{role}", permission: clientsWrite, tag: "Clients", summary: "Take a role away from a client", status: 204, guarded: true, audit: "client.role_remove", handle: removeClientRole},
	}
}

// Tenants

func listTenants(c *call) (any, error) {
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	rows, err := directory.ListTenants(c.ctx(), c.pool, after, limit+1)
	if err != nil {
		return nil, err
	}
	rows, next := trim(rows, limit, func(t directory.Tenant) string { return t.ID })
	ids := make([]string, len(rows))
	for i, t := range rows {
		ids[i] = t.ID
	}
	owned, err := directory.Owned(c.ctx(), c.pool, "", directory.KindTenant, ids)
	if err != nil {
		return nil, err
	}
	out := tenantList{Items: make([]tenantBody, len(rows)), Next: next}
	for i, t := range rows {
		out.Items[i] = tenantBody{tenantInput: tenantInput{ID: t.ID, Name: t.Name}, Locked: owned[t.ID]}
	}
	return out, nil
}

func createTenant(c *call) (any, error) {
	in, err := decode[tenantInput](c)
	if err != nil {
		return nil, err
	}
	if err := identity.TenantID(in.ID); err != nil {
		return nil, invalid("%v", err)
	}
	if err := directory.CreateTenant(c.ctx(), c.pool, in.ID, in.Name); err != nil {
		return nil, err
	}
	c.target = in.ID
	return tenantBody{tenantInput: in}, nil
}

func getTenant(c *call) (any, error) {
	t, err := directory.GetTenant(c.ctx(), c.pool, c.tenant)
	if err != nil {
		return nil, err
	}
	// The file owns the system realm only through its settings, so it is never
	// owned as a tenant.
	owned, err := directory.Owned(c.ctx(), c.pool, "", directory.KindTenant, []string{t.ID})
	return tenantBody{tenantInput: tenantInput{ID: t.ID, Name: t.Name}, Locked: owned[t.ID]}, err
}

func rotateSigningKey(c *call) (any, error) {
	if err := c.keys.Rotate(c.ctx(), c.tenant); err != nil {
		return nil, err
	}
	return nil, nil
}

// Settings

func getSettings(c *call) (any, error) {
	s, err := directory.GetSettings(c.ctx(), c.pool, c.tenant)
	if err != nil {
		return nil, err
	}
	locked, err := directory.SettingsOwned(c.ctx(), c.pool, c.tenant)
	if err != nil {
		return nil, err
	}
	return settingsBody{
		RefreshIdleSeconds: int64(s.RefreshIdle.Seconds()), RefreshMaxSeconds: int64(s.RefreshMax.Seconds()),
		SSOIdleSeconds: int64(s.SSOIdle.Seconds()), SSOMaxSeconds: int64(s.SSOMax.Seconds()),
		InvitationTTLSeconds: int64(s.InvitationTTL.Seconds()),
		TokenMetadataClaims:  list(s.TokenMetadataClaims),
		MFA:                  string(s.MFA),
		SecurityNotices:      string(s.SecurityNotices),
		AccountPage:          string(s.AccountPage),
		TokenClaims:          string(s.TokenClaims),

		PersonalAccessTokens:              string(s.PersonalTokens),
		PersonalAccessTokenMaxDays:        s.PersonalTokenMaxDays,
		PersonalAccessTokenPasswordChange: string(s.PersonalTokenPasswordChange),
		SCIMEmailVerified:                 string(s.SCIMEmailVerified),

		SuspiciousSignIn: string(s.SuspiciousSignIn),

		PageTitle: s.PageTitle, Logo: s.Logo, DefaultLocale: s.DefaultLocale,
		Locked: locked,
	}, nil
}

func putSettings(c *call) (any, error) {
	in, err := decode[settingsBody](c)
	if err != nil {
		return nil, err
	}
	// A caller of the previous release sends no single sign-on lifetimes.
	if in.SSOIdleSeconds == 0 {
		in.SSOIdleSeconds = int64(directory.DefaultSettings.SSOIdle.Seconds())
	}
	if in.SSOMaxSeconds == 0 {
		in.SSOMaxSeconds = int64(directory.DefaultSettings.SSOMax.Seconds())
	}
	if in.InvitationTTLSeconds == 0 {
		in.InvitationTTLSeconds = int64(directory.DefaultSettings.InvitationTTL.Seconds())
	}
	c.details = map[string]any{
		"invitation_ttl_seconds": in.InvitationTTLSeconds,
		"refresh_idle_seconds":   in.RefreshIdleSeconds, "refresh_max_seconds": in.RefreshMaxSeconds,
		"sso_idle_seconds": in.SSOIdleSeconds, "sso_max_seconds": in.SSOMaxSeconds,
		"token_metadata_claims": normalised(in.TokenMetadataClaims),
		// The logo itself is too large for an audit event.
		"page_title": in.PageTitle, "logo": in.Logo != "",
	}
	previous, err := directory.ReplaceSettings(c.ctx(), c.pool, c.tenant, directory.Settings{
		RefreshIdle: secondsToDuration(in.RefreshIdleSeconds), RefreshMax: secondsToDuration(in.RefreshMaxSeconds),
		SSOIdle: secondsToDuration(in.SSOIdleSeconds), SSOMax: secondsToDuration(in.SSOMaxSeconds),
		InvitationTTL:       secondsToDuration(in.InvitationTTLSeconds),
		TokenMetadataClaims: in.TokenMetadataClaims,
		MFA:                 directory.MFAPolicy(in.MFA),
		SecurityNotices:     directory.NoticePolicy(in.SecurityNotices),
		AccountPage:         directory.AccountPagePolicy(in.AccountPage),
		TokenClaims:         directory.TokenClaimsPolicy(in.TokenClaims),

		PersonalTokens:              directory.PersonalTokenPolicy(in.PersonalAccessTokens),
		PersonalTokenMaxDays:        in.PersonalAccessTokenMaxDays,
		PersonalTokenPasswordChange: directory.PersonalTokenPasswordPolicy(in.PersonalAccessTokenPasswordChange),
		SCIMEmailVerified:           directory.SCIMEmailVerifiedPolicy(in.SCIMEmailVerified),

		SuspiciousSignIn: directory.SuspiciousSignInPolicy(in.SuspiciousSignIn),

		Branding: directory.Branding{PageTitle: in.PageTitle, Logo: in.Logo, DefaultLocale: in.DefaultLocale},
	})
	if err != nil {
		return nil, err
	}
	// A request without mfa keeps the policy, so an older caller cannot turn it off.
	if in.MFA == "" {
		in.MFA = string(previous)
	}
	c.details["mfa"], c.details["mfa_previous"] = in.MFA, string(previous)
	if in.SecurityNotices == "" || in.AccountPage == "" || in.TokenClaims == "" || in.PersonalAccessTokens == "" || in.PersonalAccessTokenMaxDays == nil || in.PersonalAccessTokenPasswordChange == "" || in.SuspiciousSignIn == "" || in.SCIMEmailVerified == "" || in.DefaultLocale == "" {
		// Also a request without them must show the values that are in force.
		now, err := directory.GetSessionSettings(c.ctx(), c.pool, c.tenant)
		if err != nil {
			return nil, err
		}
		in.SecurityNotices = cmp.Or(in.SecurityNotices, string(now.SecurityNotices))
		in.AccountPage = cmp.Or(in.AccountPage, string(now.AccountPage))
		in.TokenClaims = cmp.Or(in.TokenClaims, string(now.TokenClaims))
		in.PersonalAccessTokens = cmp.Or(in.PersonalAccessTokens, string(now.PersonalTokens))
		if in.PersonalAccessTokenMaxDays == nil {
			in.PersonalAccessTokenMaxDays = now.PersonalTokenMaxDays
		}
		in.PersonalAccessTokenPasswordChange = cmp.Or(in.PersonalAccessTokenPasswordChange, string(now.PersonalTokenPasswordChange))
		in.SuspiciousSignIn = cmp.Or(in.SuspiciousSignIn, string(now.SuspiciousSignIn))
		in.SCIMEmailVerified = cmp.Or(in.SCIMEmailVerified, string(now.SCIMEmailVerified))
		in.DefaultLocale = cmp.Or(in.DefaultLocale, now.DefaultLocale)
	}
	c.details["suspicious_sign_in"] = in.SuspiciousSignIn
	c.details["security_notices"], c.details["account_page"], c.details["token_claims"] = in.SecurityNotices, in.AccountPage, in.TokenClaims
	c.details["personal_access_tokens"], c.details["personal_access_token_max_days"], c.details["personal_access_token_password_change"] = in.PersonalAccessTokens, *in.PersonalAccessTokenMaxDays, in.PersonalAccessTokenPasswordChange
	c.details["scim_email_verified"] = in.SCIMEmailVerified
	c.details["default_locale"] = in.DefaultLocale
	in.TokenMetadataClaims = list(in.TokenMetadataClaims)
	in.Locked = false
	return in, nil
}

// list turns no entries into an empty JSON array instead of null.
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// normalised returns the values sorted and each once, as they are stored, for
// the audit log.
func normalised(s []string) []string {
	return list(slices.Compact(slices.Sorted(slices.Values(s))))
}

// Users

func toUserBody(u directory.User) userBody {
	meta := u.Metadata
	if meta == nil {
		meta = map[string]any{}
	}
	return userBody{ID: u.Subject(), Email: u.Email, Username: u.Username, Name: u.Name, Metadata: meta, State: u.State, EmailVerified: u.EmailVerified}
}

func listUsers(c *call) (any, error) {
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	var cursor pgtype.UUID
	if after == "" {
		cursor = pgtype.UUID{Valid: true}
	} else if cursor, err = userID(after); err != nil {
		return nil, invalid("after is not a user id")
	}
	q, err := c.searchOf()
	if err != nil {
		return nil, err
	}
	var rows []directory.User
	if q == "" {
		rows, err = directory.ListUsers(c.ctx(), c.pool, c.tenant, cursor, limit+1)
	} else {
		rows, err = directory.SearchUsers(c.ctx(), c.pool, c.tenant, q, cursor, limit+1)
	}
	if err != nil {
		return nil, err
	}
	rows, next := trim(rows, limit, func(u directory.User) string { return u.Subject() })
	out := userList{Items: make([]userBody, len(rows)), Next: next}
	for i, u := range rows {
		out.Items[i] = toUserBody(u)
	}
	if err := c.addFactors(rows, out.Items); err != nil {
		return nil, err
	}
	return out, nil
}

func createUser(c *call) (any, error) {
	in, err := decode[createUserBody](c)
	if err != nil {
		return nil, err
	}
	u, err := directory.CreateUser(c.ctx(), c.pool, c.tenant, directory.NewUser{
		Profile:  directory.Profile{Email: in.Email, Username: in.Username, Name: in.Name, Metadata: in.Metadata},
		Password: in.Password,
	})
	if err != nil {
		return nil, err
	}
	c.target = u.Subject()
	return toUserBody(u), nil
}

func getUser(c *call) (any, error) {
	id, err := userID(c.param("user"))
	if err != nil {
		return nil, err
	}
	u, err := c.user(id)
	if err != nil {
		return nil, err
	}
	access, err := directory.UserAccess(c.ctx(), c.pool, c.tenant, id)
	if err != nil {
		return nil, err
	}
	body, err := c.userBody(u)
	body.Roles = access.Roles
	return body, err
}

// userBody is the answer about one user.
func (c *call) userBody(u directory.User) (userBody, error) {
	out := []userBody{toUserBody(u)}
	err := c.addFactors([]directory.User{u}, out)
	return out[0], err
}

// addFactors says in the answers about the users who has a second factor.
func (c *call) addFactors(users []directory.User, out []userBody) error {
	ids := make([]pgtype.UUID, len(users))
	for i, u := range users {
		ids[i] = u.ID
	}
	enabled, err := totp.ConfirmedUsers(c.ctx(), c.pool, c.tenant, ids)
	if err != nil {
		return err
	}
	if err := c.addPhones(users, out); err != nil {
		return err
	}
	// Only how many codes are left. The codes are not stored, so nobody can read them.
	left, err := totp.RecoveryCodesLeftOf(c.ctx(), dbgen.New(c.pool), c.tenant, ids)
	if err != nil {
		return err
	}
	var passkeys map[pgtype.UUID]int
	if c.passkeys != nil {
		if passkeys, err = passkey.CountOf(c.ctx(), c.pool, c.tenant, ids); err != nil {
			return err
		}
	}
	for i, u := range users {
		out[i].MFAEnabled = enabled[u.ID]
		out[i].RecoveryCodesLeft = left[u.ID]
		out[i].PasskeyCount = passkeys[u.ID]
	}
	return nil
}

// resetMFA removes the second factors of a user who lost the device.
func resetMFA(c *call) (any, error) {
	if c.tenant == directory.SystemTenant {
		return nil, errCommandLine
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	return nil, c.factors.Reset(c.ctx(), c.tenant, id)
}

// resetRecoveryCodes deletes the recovery codes of a user, for example after
// they were seen by someone else. The factor stays.
func resetRecoveryCodes(c *call) (any, error) {
	if c.tenant == directory.SystemTenant {
		return nil, errCommandLine
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	return nil, c.factors.ResetRecoveryCodes(c.ctx(), c.tenant, id)
}

// issueEnrolmentCode makes a code that lets the user set up the first factor,
// for a user who cannot get it by email. It replaces the code that the user had.
func issueEnrolmentCode(c *call) (any, error) {
	if c.tenant == directory.SystemTenant {
		return nil, commandLineError("the enrolment code of a user of the system realm is issued from the command line: tugra mfa enrol-code <login>")
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	confirmed, err := c.factors.Confirmed(c.ctx(), c.tenant, id)
	if err != nil {
		return nil, err
	}
	if confirmed {
		return nil, fmt.Errorf("%w: the user has a second factor already; reset it first", directory.ErrExists)
	}
	if c.mail.EnrolCodes == nil {
		return nil, errors.New("enrolment codes are not set up")
	}
	code, err := c.mail.EnrolCodes.Issue(c.ctx(), c.tenant, id, enrolcode.SourceAdmin)
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"expires_in": int(enrolcode.TTL.Seconds())}
	return enrolmentCodeBody{Code: code, ExpiresIn: int(enrolcode.TTL.Seconds())}, nil
}

// user reads a user. A deleted user does not exist for the API.
func (c *call) user(id pgtype.UUID) (directory.User, error) {
	u, err := directory.GetUser(c.ctx(), c.pool, c.tenant, id)
	if err == nil && u.State == "deleted" {
		err = directory.ErrNotFound
	}
	return u, err
}

// manageUser reads the id of the user in the path and applies the rule that
// protects users who hold tugra: permissions.
func (c *call) manageUser() (pgtype.UUID, error) {
	id, err := userID(c.param("user"))
	if err != nil {
		return id, err
	}
	if _, err := c.user(id); err != nil {
		return id, err
	}
	access, err := directory.UserAccess(c.ctx(), c.pool, c.tenant, id)
	if err != nil {
		return id, err
	}
	return id, c.p.MayManageSubject(access.Permissions)
}

func putUser(c *call) (any, error) {
	in, err := decode[profileBody](c)
	if err != nil {
		return nil, err
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	before, err := c.user(id)
	if err != nil {
		return nil, err
	}
	u, err := directory.UpdateUser(c.ctx(), c.pool, c.tenant, id, directory.Profile{Email: in.Email, Username: in.Username, Name: in.Name, Metadata: in.Metadata})
	if err != nil {
		return nil, err
	}
	if before.Email != "" && !strings.EqualFold(before.Email, u.Email) {
		c.mail.Notices.EmailChanged(c.ctx(), c.tenant, id, before.Email)
	}
	return c.userBody(u)
}

func deleteUser(c *call) (any, error) {
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	return nil, directory.SetState(c.ctx(), c.pool, c.tenant, id, "deleted")
}

func putUserState(c *call) (any, error) {
	in, err := decode[stateBody](c)
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"state": in.State}
	if in.State != "active" && in.State != "suspended" {
		return nil, invalid("state is active or suspended; delete a user with DELETE")
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	return nil, directory.SetState(c.ctx(), c.pool, c.tenant, id, in.State)
}

func putUserPassword(c *call) (any, error) {
	in, err := decode[passwordBody](c)
	if err != nil {
		return nil, err
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	return nil, directory.SetPassword(c.ctx(), c.pool, c.tenant, id, in.Password)
}

func sendEmailVerification(c *call) (any, error) {
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	u, err := c.user(id)
	if err != nil {
		return nil, err
	}
	return nil, c.mail.Verify.Send(c.ctx(), c.tenant, u)
}

func markEmailVerified(c *call) (any, error) {
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"via": "management"}
	return nil, directory.MarkEmailVerified(c.ctx(), c.pool, c.tenant, id)
}

// Invitations

func listInvitations(c *call) (any, error) {
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	from := pgtype.UUID{Valid: true}
	if after != "" {
		if err := from.Scan(after); err != nil {
			return nil, invalid("after is not a cursor of this list")
		}
	}
	found, err := directory.ListInvitations(c.ctx(), c.pool, c.tenant, from, limit+1)
	if err != nil {
		return nil, err
	}
	out := invitationList{Items: []invitationBody{}}
	for _, i := range found {
		out.Items = append(out.Items, invitationBody{
			UserID: directory.UUIDString(i.UserID), Email: i.Email, Name: i.Name, Roles: nonNil(i.Roles),
			CreatedAt: i.Created.UTC().Format(time.RFC3339), ExpiresAt: i.ExpiresAt.UTC().Format(time.RFC3339),
		})
	}
	out.Items, out.Next = trim(out.Items, limit, func(i invitationBody) string { return i.UserID })
	return out, nil
}

func createInvitation(c *call) (any, error) {
	in, err := decode[invitationInput](c)
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"roles": normalised(in.Roles)}
	var ttl time.Duration
	if in.ExpiresIn != 0 {
		ttl = secondsToDuration(in.ExpiresIn)
		if err := directory.ValidInvitationTTL(ttl); err != nil {
			return nil, err
		}
	}
	// Before anything about the address is looked at.
	for _, role := range in.Roles {
		permissions, err := directory.RolePermissions(c.ctx(), c.pool, c.tenant, role)
		if errors.Is(err, directory.ErrNotFound) {
			return nil, invalid("there is no role %q", role)
		}
		if err != nil {
			return nil, err
		}
		if err := c.p.MayHandleRole(permissions, permissions); err != nil {
			return nil, err
		}
	}
	result, err := c.mail.Invitations.Invite(c.ctx(), c.tenant, invitation.Invite{
		Email: in.Email, Name: in.Name, Roles: in.Roles, TTL: ttl,
		// An invited user who holds more than the caller is left alone, and the
		// answer does not tell.
		May: func(ctx context.Context, id pgtype.UUID) (bool, error) {
			access, err := directory.UserAccess(ctx, c.pool, c.tenant, id)
			return c.p.MayManageSubject(access.Permissions) == nil, err
		},
	})
	if err != nil {
		return nil, err
	}
	c.target = result.UserID
	if !result.Sent {
		c.failure = "no_recipient"
	}
	return nil, nil
}

func resendInvitation(c *call) (any, error) {
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	u, err := c.user(id)
	if err != nil {
		return nil, err
	}
	return nil, c.mail.Invitations.Resend(c.ctx(), c.tenant, u)
}

func revokeInvitation(c *call) (any, error) {
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	return nil, directory.RevokeInvitation(c.ctx(), c.pool, c.tenant, id)
}

// Sessions

func listSessions(c *call) (any, error) {
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	id, err := userID(c.param("user"))
	if err != nil {
		return nil, err
	}
	if _, err := c.user(id); err != nil {
		return nil, err
	}
	cursor := pgtype.UUID{Valid: true}
	if after != "" && cursor.Scan(after) != nil {
		return nil, invalid("after is not a session id")
	}
	rows, err := directory.ListSessions(c.ctx(), c.pool, c.tenant, id, cursor, limit+1)
	if err != nil {
		return nil, err
	}
	rows, next := trim(rows, limit, func(s directory.UserSession) string { return directory.UUIDString(s.ID) })
	out := sessionList{Items: make([]sessionBody, len(rows)), Next: next}
	for i, s := range rows {
		out.Items[i] = toSessionBody(s)
	}
	return out, nil
}

func toSessionBody(s directory.UserSession) sessionBody {
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	body := sessionBody{
		ID: directory.UUIDString(s.ID), Type: s.Kind, ClientID: s.ClientID,
		CreatedAt: at(s.CreatedAt), LastUsedAt: at(s.LastUsedAt), AuthTime: at(s.AuthTime), ExpiresAt: at(s.ExpiresAt),
	}
	if s.SSOSessionID.Valid {
		body.SSOSessionID = directory.UUIDString(s.SSOSessionID)
	}
	return body
}

// Consents

func listConsents(c *call) (any, error) {
	id, err := userID(c.param("user"))
	if err != nil {
		return nil, err
	}
	if _, err := c.user(id); err != nil {
		return nil, err
	}
	rows, err := directory.ListConsents(c.ctx(), c.pool, c.tenant, id)
	if err != nil {
		return nil, err
	}
	out := consentList{Items: make([]consentBody, len(rows))}
	for i, r := range rows {
		out.Items[i] = consentBody{
			ClientID: r.ClientID, ClientName: r.ClientName, Scopes: nonNil(r.Scopes),
			GrantedAt: r.Granted.UTC().Format(time.RFC3339), UpdatedAt: r.Updated.UTC().Format(time.RFC3339),
		}
	}
	return out, nil
}

func revokeConsent(c *call) (any, error) {
	client := c.param("client")
	user, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	c.targetType, c.target = "client", client
	c.details = map[string]any{"via": "management", "user": directory.UUIDString(user)}
	return nil, directory.RevokeConsent(c.ctx(), c.pool, c.tenant, user, client)
}

// Every session.end of the API says who it was about and that an administrator
// ended it.
func (c *call) sessionEndDetails(user pgtype.UUID) {
	c.details = map[string]any{"via": "management", "user": directory.UUIDString(user)}
}

func endSession(c *call) (any, error) {
	id, err := userID(c.param("session")) // a session id is a uuid too
	if err != nil {
		return nil, err
	}
	user, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	c.sessionEndDetails(user)
	kind, err := directory.EndUserSession(c.ctx(), c.pool, c.tenant, user, id)
	if err != nil {
		return nil, err
	}
	if kind == directory.SessionSSO {
		c.targetType = "sso_session"
	}
	return nil, nil
}

func endAllSessions(c *call) (any, error) {
	user, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	c.sessionEndDetails(user)
	c.targetType, c.target = "user", directory.UUIDString(user)
	return nil, directory.EndUserSessions(c.ctx(), c.pool, c.tenant, user)
}

// roleToHandle returns the permissions of the role in the path, after checking
// the escalation rule for roles.
func (c *call) roleToHandle() ([]string, error) {
	permissions, err := directory.RolePermissions(c.ctx(), c.pool, c.tenant, c.param("role"))
	if err != nil {
		return nil, err
	}
	return permissions, c.p.MayHandleRole(permissions, permissions)
}

func assignUserRole(c *call) (any, error) {
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"role": c.param("role")}
	if _, err := c.roleToHandle(); err != nil {
		return nil, err
	}
	return nil, directory.AssignRole(c.ctx(), c.pool, c.tenant, id, c.param("role"))
}

func removeUserRole(c *call) (any, error) {
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"role": c.param("role")}
	if _, err := c.roleToHandle(); err != nil {
		return nil, err
	}
	return nil, directory.RemoveRole(c.ctx(), c.pool, c.tenant, id, c.param("role"))
}

// Roles and permissions

func toRoleBody(r directory.Role) roleBody {
	return roleBody{roleInput: roleInput{ID: r.ID, Name: r.Name, Permissions: nonNil(r.Permissions)}}
}

func listRoles(c *call) (any, error) {
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	rows, err := directory.ListRoles(c.ctx(), c.pool, c.tenant, after, limit+1)
	if err != nil {
		return nil, err
	}
	rows, next := trim(rows, limit, func(r directory.Role) string { return r.ID })
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	owned, err := directory.Owned(c.ctx(), c.pool, c.tenant, directory.KindRole, ids)
	if err != nil {
		return nil, err
	}
	out := roleList{Items: make([]roleBody, len(rows)), Next: next}
	for i, r := range rows {
		out.Items[i] = toRoleBody(r)
		out.Items[i].Locked = owned[r.ID]
	}
	return out, nil
}

func getRole(c *call) (any, error) {
	r, err := directory.GetRole(c.ctx(), c.pool, c.tenant, c.param("role"))
	if err != nil {
		return nil, err
	}
	owned, err := directory.Owned(c.ctx(), c.pool, c.tenant, directory.KindRole, []string{r.ID})
	body := toRoleBody(r)
	body.Locked = owned[r.ID]
	return body, err
}

func createRole(c *call) (any, error) {
	in, err := decode[roleInput](c)
	if err != nil {
		return nil, err
	}
	c.target, c.details = in.ID, map[string]any{"permissions": normalised(in.Permissions)}
	if err := c.p.MayHandleRole(nil, in.Permissions); err != nil {
		return nil, err
	}
	role := directory.Role{ID: in.ID, Name: in.Name, Permissions: in.Permissions}
	if err := directory.CreateRole(c.ctx(), c.pool, c.tenant, role); err != nil {
		return nil, err
	}
	return getRole2(c, in.ID)
}

func getRole2(c *call, id string) (any, error) {
	r, err := directory.GetRole(c.ctx(), c.pool, c.tenant, id)
	return toRoleBody(r), err
}

func putRole(c *call) (any, error) {
	in, err := decode[updateRoleBody](c)
	if err != nil {
		return nil, err
	}
	before, err := directory.RolePermissions(c.ctx(), c.pool, c.tenant, c.param("role"))
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"permissions_before": before, "permissions": normalised(in.Permissions)}
	if err := c.p.MayHandleRole(before, in.Permissions); err != nil {
		return nil, err
	}
	role := directory.Role{ID: c.param("role"), Name: in.Name, Permissions: in.Permissions}
	if err := directory.UpdateRole(c.ctx(), c.pool, c.tenant, role); err != nil {
		return nil, err
	}
	return getRole2(c, role.ID)
}

func deleteRole(c *call) (any, error) {
	before, err := directory.RolePermissions(c.ctx(), c.pool, c.tenant, c.param("role"))
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"permissions_before": before}
	if err := c.p.MayHandleRole(before, nil); err != nil {
		return nil, err
	}
	return nil, directory.DeleteRole(c.ctx(), c.pool, c.tenant, c.param("role"))
}

func listPermissions(c *call) (any, error) {
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	rows, err := directory.ListPermissions(c.ctx(), c.pool, c.tenant, after, limit+1)
	if err != nil {
		return nil, err
	}
	rows, next := trim(rows, limit, func(s string) string { return s })
	owned, err := directory.Owned(c.ctx(), c.pool, c.tenant, directory.KindPermission, rows)
	if err != nil {
		return nil, err
	}
	out := permissionList{Items: make([]permissionBody, len(rows)), Next: next}
	for i, name := range rows {
		out.Items[i] = permissionBody{permissionInput: permissionInput{Name: name}, Locked: owned[name]}
	}
	return out, nil
}

func createPermission(c *call) (any, error) {
	in, err := decode[permissionInput](c)
	if err != nil {
		return nil, err
	}
	c.target = in.Name
	return permissionBody{permissionInput: in}, directory.CreatePermission(c.ctx(), c.pool, c.tenant, in.Name)
}

func deletePermission(c *call) (any, error) {
	return nil, directory.DeletePermission(c.ctx(), c.pool, c.tenant, c.param("permission"))
}

// Clients

func toClientBody(cl directory.Client) clientBody {
	return clientBody{
		ID: cl.ID, Kind: cl.Kind, Name: cl.Name, Audience: cl.Audience, Grants: nonNil(cl.Grants),
		Public: cl.Public, ManagementAPI: cl.ManagementAPI, Disabled: cl.Disabled,
		RedirectURIs: nonNil(cl.RedirectURIs), PostLogoutRedirectURIs: nonNil(cl.PostLogoutRedirectURIs), Scopes: nonNil(cl.Scopes),
		LoginURL: cl.LoginURL, LoginClient: cl.LoginClient, PKCERequired: cl.RequiresPKCE(),
		BackchannelLogoutURI: cl.BackchannelLogoutURI, BackchannelLogoutSessionRequired: cl.BackchannelLogoutSessionRequired,
		RequireConsent: cl.RequireConsent,
	}
}

func listClients(c *call) (any, error) {
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	rows, err := directory.ListClients(c.ctx(), c.pool, c.tenant, after, limit+1)
	if err != nil {
		return nil, err
	}
	rows, next := trim(rows, limit, func(cl directory.Client) string { return cl.ID })
	ids := make([]string, len(rows))
	for i, cl := range rows {
		ids[i] = cl.ID
	}
	owned, err := directory.Owned(c.ctx(), c.pool, c.tenant, directory.KindClient, ids)
	if err != nil {
		return nil, err
	}
	out := clientList{Items: make([]clientBody, len(rows)), Next: next}
	for i, cl := range rows {
		out.Items[i] = toClientBody(cl)
		out.Items[i].Locked = owned[cl.ID]
	}
	return out, nil
}

func getClient(c *call) (any, error) {
	cl, err := directory.GetClient(c.ctx(), c.pool, c.tenant, c.param("client"))
	if err != nil {
		return nil, err
	}
	access, err := directory.ClientAccess(c.ctx(), c.pool, c.tenant, cl.ID)
	if err != nil {
		return nil, err
	}
	owned, err := directory.Owned(c.ctx(), c.pool, c.tenant, directory.KindClient, []string{cl.ID})
	if err != nil {
		return nil, err
	}
	body := toClientBody(cl)
	body.Roles, body.Locked = access.Roles, owned[cl.ID]
	return body, nil
}

func createClient(c *call) (any, error) {
	in, err := decode[createClientBody](c)
	if err != nil {
		return nil, err
	}
	cl := directory.Client{
		ID: in.ID, Name: in.Name, Audience: in.Audience, Grants: in.Grants, Public: in.Public, ManagementAPI: in.ManagementAPI, Disabled: in.Disabled,
		RedirectURIs: in.RedirectURIs, PostLogoutRedirectURIs: in.PostLogoutRedirectURIs, Scopes: in.Scopes, LoginURL: in.LoginURL, LoginClient: in.LoginClient,
		BackchannelLogoutURI: in.BackchannelLogoutURI, BackchannelLogoutSessionRequired: in.BackchannelLogoutSessionRequired,
		RequireConsent: in.RequireConsent,
	}
	c.target, c.details = in.ID, clientDetails(cl)
	// The checks of the input come before any query: a NUL byte in the id would
	// fail in the database.
	if err := cl.ValidateIn(c.tenant); err != nil {
		return nil, err
	}
	if err := c.checkBackchannelURI(cl); err != nil {
		return nil, err
	}
	// Another client may name this id already, although it does not exist.
	named, err := directory.IsLoginClient(c.ctx(), c.pool, c.tenant, in.ID)
	if err != nil {
		return nil, err
	}
	if err := c.p.MayChangeClient(management.ClientState{}, management.ClientState{ManagementAPI: in.ManagementAPI, LoginURL: in.LoginURL != "", LoginClient: named}); err != nil {
		return nil, err
	}
	if err := directory.CreateClient(c.ctx(), c.pool, c.tenant, cl); err != nil {
		return nil, err
	}
	return getClient2(c, in.ID)
}

func getClient2(c *call, id string) (any, error) {
	cl, err := directory.GetClient(c.ctx(), c.pool, c.tenant, id)
	return toClientBody(cl), err
}

// clientState returns what the escalation rules need to know about the client
// in the path, after applying the rule that protects clients that hold tugra:
// permissions.
func (c *call) clientState() (directory.Client, management.ClientState, error) {
	cl, err := directory.GetClient(c.ctx(), c.pool, c.tenant, c.param("client"))
	if err != nil {
		return cl, management.ClientState{}, err
	}
	access, err := directory.ClientAccess(c.ctx(), c.pool, c.tenant, cl.ID)
	if err != nil {
		return cl, management.ClientState{}, err
	}
	named, err := directory.IsLoginClient(c.ctx(), c.pool, c.tenant, cl.ID)
	if err != nil {
		return cl, management.ClientState{}, err
	}
	state := management.ClientState{ManagementAPI: cl.ManagementAPI, LoginURL: cl.LoginURL != "", LoginClient: named, Permissions: access.Permissions}
	return cl, state, c.p.MayManageSubject(access.Permissions)
}

func putClient(c *call) (any, error) {
	in, err := decode[updateClientBody](c)
	if err != nil {
		return nil, err
	}
	cl, before, err := c.clientState()
	if err != nil {
		return nil, err
	}
	update := directory.Client{
		ID: cl.ID, Name: in.Name, Audience: in.Audience, Grants: in.Grants, Public: in.Public, ManagementAPI: in.ManagementAPI, Disabled: in.Disabled,
		RedirectURIs: in.RedirectURIs, PostLogoutRedirectURIs: in.PostLogoutRedirectURIs, Scopes: in.Scopes, LoginURL: in.LoginURL, LoginClient: in.LoginClient,
		BackchannelLogoutURI: in.BackchannelLogoutURI, BackchannelLogoutSessionRequired: in.BackchannelLogoutSessionRequired,
		RequireConsent: in.RequireConsent,
	}
	c.details = clientDetails(update)
	after := management.ClientState{ManagementAPI: in.ManagementAPI, LoginURL: in.LoginURL != "", Permissions: before.Permissions}
	if err := c.p.MayChangeClient(before, after); err != nil {
		return nil, err
	}
	if err := c.checkBackchannelURI(update); err != nil {
		return nil, err
	}
	if err := directory.UpdateClient(c.ctx(), c.pool, c.tenant, update); err != nil {
		return nil, err
	}
	return getClient2(c, cl.ID)
}

// changeClient applies the rules for a change of the client that keeps its
// settings and permissions as they are.
func (c *call) changeClient() (directory.Client, error) {
	cl, state, err := c.clientState()
	if err != nil {
		return cl, err
	}
	return cl, c.p.MayChangeClient(state, state)
}

func deleteClient(c *call) (any, error) {
	cl, err := c.changeClient()
	if err != nil {
		return nil, err
	}
	return nil, directory.DeleteClient(c.ctx(), c.pool, c.tenant, cl.ID)
}

func addClientSecret(c *call) (any, error) {
	cl, err := c.changeClient()
	if err != nil {
		return nil, err
	}
	secret := directory.NewSecret()
	slot, err := directory.AddClientSecret(c.ctx(), c.pool, c.tenant, cl.ID, secret)
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"slot": slot}
	return secretBody{Slot: slot, Secret: secret}, nil
}

func removeClientSecret(c *call) (any, error) {
	cl, err := c.changeClient()
	if err != nil {
		return nil, err
	}
	slot, err := strconv.ParseInt(c.param("slot"), 10, 16)
	if err != nil {
		return nil, directory.ErrNotFound
	}
	return nil, directory.RemoveClientSecret(c.ctx(), c.pool, c.tenant, cl.ID, int16(slot))
}

func assignClientRole(c *call) (any, error) {
	cl, before, err := c.clientState()
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"role": c.param("role")}
	granted, err := c.roleToHandle()
	if err != nil {
		return nil, err
	}
	after := management.ClientState{ManagementAPI: before.ManagementAPI, Permissions: append(slices.Clone(before.Permissions), granted...)}
	if err := c.p.MayChangeClient(before, after); err != nil {
		return nil, err
	}
	return nil, directory.AssignClientRole(c.ctx(), c.pool, c.tenant, cl.ID, c.param("role"))
}

func removeClientRole(c *call) (any, error) {
	c.details = map[string]any{"role": c.param("role")}
	cl, err := c.changeClient()
	if err != nil {
		return nil, err
	}
	if _, err := c.roleToHandle(); err != nil {
		return nil, err
	}
	return nil, directory.RemoveClientRole(c.ctx(), c.pool, c.tenant, cl.ID, c.param("role"))
}

func clientDetails(cl directory.Client) map[string]any {
	return map[string]any{
		"grants": normalised(cl.Grants), "public": cl.Public, "management_api": cl.ManagementAPI, "disabled": cl.Disabled,
		"redirect_uris": len(cl.RedirectURIs), "post_logout_redirect_uris": len(cl.PostLogoutRedirectURIs),
		"scopes": normalised(cl.Scopes), "login_url": cl.LoginURL != "",
		"backchannel_logout": cl.BackchannelLogoutURI != "", "backchannel_logout_session_required": cl.BackchannelLogoutSessionRequired,
		"require_consent": cl.RequireConsent,
	}
}

// Caller

// getMe says who the token is. The permissions come from the database, which
// Authenticate read for this request, and only those of Tugra are returned.
// A system caller holds all of them.
func getMe(c *call) (any, error) {
	held := directory.ManagementPermissions
	if !c.p.System() {
		held = nil
		for _, p := range c.p.Permissions {
			if slices.Contains(directory.ManagementPermissions, p) {
				held = append(held, p)
			}
		}
	}
	kind := "user"
	if c.p.Client {
		kind = "client"
	}
	return meBody{Realm: c.p.Realm, Subject: c.p.Subject, Type: kind, System: c.p.System(), Permissions: normalised(held), EveryPermission: c.p.MayHandleRole(directory.ManagementPermissions, nil) == nil, Token: c.p.Token}, nil
}
