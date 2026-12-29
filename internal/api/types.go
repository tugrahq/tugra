package api

// The bodies of requests and responses. The OpenAPI document is generated from
// these types.

type tenantInput struct {
	ID   string `json:"id" doc:"1 to 63 lower case letters, digits or inner hyphens; never system" rule:"tenant_id"`
	Name string `json:"name" doc:"may be left out: the tenant then has an empty name" rule:"name" optional:"yes"`
}

type tenantBody struct {
	tenantInput
	Locked bool `json:"locked" doc:"the configuration file defines the tenant with its settings, so they cannot be changed here"`
}

type tenantList struct {
	Items []tenantBody `json:"items"`
	Next  string       `json:"next,omitempty" doc:"pass it as after to get the next page; absent on the last page"`
}

type settingsBody struct {
	RefreshIdleSeconds   int64 `json:"refresh_idle_seconds" doc:"how long a refresh token stays valid without use; at least 60" rule:"refresh"`
	RefreshMaxSeconds    int64 `json:"refresh_max_seconds" doc:"how long a session can be refreshed after sign-in; at most 365 days" rule:"refresh"`
	SSOIdleSeconds       int64 `json:"sso_idle_seconds,omitempty" doc:"how long a single sign-on session in a browser stays valid without use; at least 60; 8 hours if left out" rule:"refresh"`
	SSOMaxSeconds        int64 `json:"sso_max_seconds,omitempty" doc:"how long a single sign-on session lasts after sign-in; at most 365 days and not below the idle time; 24 hours if left out" rule:"refresh"`
	InvitationTTLSeconds int64 `json:"invitation_ttl_seconds,omitempty" doc:"how long the link of an invitation works; 5 minutes to 30 days; 7 days if left out" rule:"invitation_ttl"`

	MFA string `json:"mfa,omitempty" enum:"off,optional,required" doc:"whether users need a second factor: off, optional or required; a request that leaves it out keeps the current value. With required, a new sign-in of a user without a factor only sets one up; refresh tokens that exist keep working until they expire"`

	SecurityNotices string `json:"security_notices,omitempty" enum:"on,off" doc:"whether users get an email when their password, second factor or email address changes, or when someone else ends all their sessions: on or off; on for a new tenant, and a request that leaves it out keeps the current value. The message has no link"`

	AccountPage string `json:"account_page,omitempty" enum:"on,off" doc:"whether the built-in account page <issuer>/account is served, where users change their password, end their sessions and manage their second factor: on or off; on for a new tenant, and a request that leaves it out keeps the current value"`

	TokenClaims string `json:"token_claims,omitempty" enum:"roles_and_permissions,roles_only" doc:"which authorization claims go into access tokens, ID tokens and UserInfo: roles_and_permissions, or roles_only to leave the permissions claim out and keep tokens small; roles_and_permissions for a new tenant, and a request that leaves it out keeps the current value. Tokens for the management audience always keep their tugra: permissions"`

	PersonalAccessTokens string `json:"personal_access_tokens,omitempty" enum:"on,off" doc:"whether users may make personal access tokens, long-lived keys for scripts and tools that work as bearer tokens at the management API and UserInfo, with at most the permissions of the user: on or off; off for a new tenant, and a request that leaves it out keeps the current value. The system realm has none"`

	PersonalAccessTokenMaxDays *int `json:"personal_access_token_max_days,omitempty" doc:"the longest lifetime of a personal access token in days, up to 3650; 0 means no maximum, so that a token that never expires is allowed; 365 for a new tenant, and a request that leaves it out keeps the current value" rule:"token_max_days"`

	PersonalAccessTokenPasswordChange string `json:"personal_access_token_password_change,omitempty" enum:"revoke,keep" doc:"what a change of the password does to the personal access tokens of the user: revoke them, or keep them; revoke for a new tenant, and a request that leaves it out keeps the current value"`

	SuspiciousSignIn  string `json:"suspicious_sign_in,omitempty" enum:"off,notify,step_up" doc:"what happens when a user signs in from a network or browser they have not used before, after the account has some history: off, notify (the user gets an email without a link; the audit log gets signin.unusual) or step_up (as notify, and a user who has a second factor has to give it where it would be skipped, such as when an earlier single sign-on session would be reused); off for a new tenant, and a request that leaves it out keeps the current value. While it is off, nothing is stored about where users sign in"`
	DefaultLocale     string `json:"default_locale,omitempty" doc:"language of the built-in pages, emails and text messages for someone whose browser asks for no language that there is: a language code that ui_locales_supported of the discovery document lists; en for a new tenant, and a request that leaves it out keeps the current value"`
	SCIMEmailVerified string `json:"scim_email_verified,omitempty" enum:"on,off" doc:"whether an email address that SCIM creates or changes counts as verified because the identity source is authoritative for it: on or off; off for a new tenant, and a request that leaves it out keeps the current value. With on, SCIM marks the address verified and removes the password, sessions and second factors of an active user whose address was not verified before"`

	TokenMetadataClaims []string `json:"token_metadata_claims" doc:"keys of the user's metadata that go into access tokens, ID tokens and UserInfo, as the metadata claim; at most 50 keys of at most 128 characters; none if left out, so a request that replaces the settings and leaves it out removes the list" rule:"claim_keys" item:"claim_key" optional:"yes"`

	PageTitle string `json:"page_title,omitempty" doc:"title shown on the built-in pages; at most 100 characters; none if left out" rule:"page_title"`
	Logo      string `json:"logo,omitempty" doc:"logo of the built-in pages as a data URI, data:image/png;base64,... or data:image/jpeg;base64,...; an image of at most 32 KiB and 1024 by 1024 pixels; none if left out" rule:"logo"`

	Locked bool `json:"locked" doc:"read only: the configuration file defines the settings, for a tenant with the tenant, so they cannot be changed here. A request may send it back, as it was read, and it is ignored" optional:"yes"`
}

type smtpBody struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security" enum:"starttls,tls"`
	Username string `json:"username,omitempty"`
	From     string `json:"from" doc:"address that messages come from"`
	FromName string `json:"from_name,omitempty"`

	AllowedSenderDomains []string `json:"allowed_sender_domains,omitempty" doc:"only for the tenant system: the domains a tenant administrator may use in from; any if empty"`

	PasswordSet bool `json:"password_set" doc:"a password is stored; it is never returned"`
	Locked      bool `json:"locked" doc:"defined by the configuration file, so it cannot be changed here"`
}

type smtpInput struct {
	Host     string `json:"host" doc:"host name or IP address; a private, loopback or link-local address only for a system administrator" rule:"host"`
	Port     int    `json:"port,omitempty" doc:"587 if left out, 465 for tls" rule:"port"`
	Security string `json:"security,omitempty" enum:"starttls,tls" doc:"starttls if left out, tls if the port is 465"`
	Username string `json:"username,omitempty" doc:"empty for a server without authentication" rule:"smtp_username"`
	Password string `json:"password,omitempty" doc:"write only; left out, the stored password stays if host, port, security and username do" rule:"smtp_password"`
	From     string `json:"from" rule:"address"`
	FromName string `json:"from_name,omitempty" doc:"at most 100 characters" rule:"from_name"`

	AllowedSenderDomains []string `json:"allowed_sender_domains,omitempty" doc:"only for the tenant system" rule:"domains" item:"domain"`
}

type smtpTestBody struct {
	To string `json:"to" doc:"the one address the test message goes to" rule:"address"`
}

type identityProviderTest struct {
	OK    bool   `json:"ok" doc:"true if the discovery document and the keys of the issuer can be read and are valid"`
	Error string `json:"error,omitempty" enum:"blocked_address,blocked_scheme,too_large,timeout,unreachable,bad_response,weak_key" doc:"what went wrong, as a class: blocked_address and blocked_scheme (the egress rules of the installation do not allow it), too_large, timeout, unreachable, bad_response (not valid, or another issuer), weak_key (SAML: no signing certificate with an RSA key of 2048 bits or more). Never a status, a body or an address"`
}

type identityProviderInput struct {
	Enabled     bool   `json:"enabled,omitempty" doc:"whether the sign-in page and idp_hint offer the provider; false if left out"`
	ClientID    string `json:"client_id" doc:"the client id of the application at Google, Microsoft (the application id), GitHub or at a generic provider, or the Services ID of Apple; for a SAML provider the entity id of Tugra, which is the audience of the assertion" rule:"idp_client_id"`
	AllowSignUp bool   `json:"allow_sign_up,omitempty" doc:"whether a person who has no account may sign in with the provider and so get one; false if left out"`

	AdditionalClientIDs []string `json:"additional_client_ids,omitempty" doc:"more audiences that the ID token of a native app may have: the Android and iOS client ids of Google, the bundle id of an iOS app for Apple; at most 10, used by the native sign-in only (POST /sign-in/social)" rule:"idp_client_ids" item:"idp_client_id"`

	DefaultRoles   []string `json:"default_roles,omitempty" doc:"ids of roles that a user gets when a sign-in with the provider creates it, and no other user; at most 20; each has to exist, and the caller has to be allowed to assign it (a role with a tugra: permission needs the same permission)" rule:"idp_roles" item:"role_id"`
	AllowedDomains []string `json:"allowed_domains,omitempty" doc:"if there are any, only a verified address of one of these domains may sign in with the provider, new users and existing ones alike; lower case, no subdomain of a listed domain matches; for Google the hd claim of the token has to be in the list too, so a consumer Google account is refused; at most 50" rule:"idp_domains" item:"idp_domain"`

	ClientSecret string `json:"client_secret,omitempty" doc:"every provider but Apple, write only; left out, the stored secret stays if client_id (and issuer) do, and a change needs a new one" rule:"idp_client_secret"`

	Issuer      string   `json:"issuer,omitempty" doc:"generic providers only, required for them: the issuer URL, https, no query, fragment or trailing slash; its /.well-known/openid-configuration is the discovery document, and the iss of every ID token has to equal it. The multi-tenant issuers of Microsoft (common, organizations, consumers) are refused: use https://login.microsoftonline.com/<tenant id>/v2.0. It cannot change while people have identities at the provider" rule:"idp_issuer"`
	Scopes      []string `json:"scopes,omitempty" doc:"generic providers only: scopes to ask for besides openid, email and profile; at most 10" rule:"idp_scopes" item:"idp_scope"`
	ButtonLabel string   `json:"button_label,omitempty" doc:"generic providers only: the text of the button of the sign-in page, at most 40 characters; the slug if left out" rule:"idp_button_label"`
	LinkByEmail bool     `json:"link_by_email,omitempty" doc:"generic providers only: link a new identity to the existing user that has the verified address. false if left out. It needs allowed_domains; a user with a tugra: permission is never linked this way"`
	EmailTrust  string   `json:"email_trust,omitempty" enum:"claim,allowed_domains" doc:"generic providers only: how an address counts as verified. claim (default): the email_verified claim of the ID token, or xms_edov of Microsoft. allowed_domains: any address of allowed_domains, which then has to be set; for a provider that sends no such claim, and it says that the directory of the provider is authoritative for those domains"`

	MicrosoftTenant string `json:"microsoft_tenant,omitempty" doc:"Microsoft only, required for it: the directory that may sign in: common (any directory and personal accounts), organizations (any directory), consumers (personal accounts) or the id of one directory, in lower case. common and organizations need allowed_domains, because the address of a person of another directory is set by the administrator of that directory. An address of a work account counts as verified only if the token has xms_edov (add it as an optional claim of the application)" rule:"idp_microsoft_tenant"`
	Type            string `json:"type,omitempty" enum:"oidc,saml" doc:"the type of a provider that has a slug: oidc (a generic OpenID Connect provider; the default) or saml (a SAML 2.0 identity provider). It is chosen when the provider is created and cannot change. google and apple have their own type"`

	MetadataURL      string `json:"metadata_url,omitempty" doc:"SAML only: the https address of the metadata of the identity provider. It is fetched when the provider is saved and again before a sign-in once it is 12 hours old. Give this or metadata_xml; with neither, the stored metadata stays. The entity id of the identity provider, its single sign-on address (HTTP-Redirect binding) and its signing certificates (at most 5; one with an RSA key under 2048 bits is left out) are read from it" rule:"saml_url"`
	MetadataXML      string `json:"metadata_xml,omitempty" doc:"SAML only, write only: the metadata of the identity provider as a document, an EntityDescriptor; it is read when the provider is saved and not kept, so it is not fetched again" rule:"saml_xml"`
	EmailAttribute   string `json:"email_attribute,omitempty" doc:"SAML only: the name of the attribute with the address; the usual names, and a name identifier of the format emailAddress, if left out" rule:"saml_attribute"`
	NameAttribute    string `json:"name_attribute,omitempty" doc:"SAML only: the name of the attribute with the display name; the usual names if left out" rule:"saml_attribute"`
	SubjectAttribute string `json:"subject_attribute,omitempty" doc:"SAML only: the name of the attribute that identifies the person at the provider; the name identifier if left out. A name identifier of the format transient is refused as a subject" rule:"saml_attribute"`

	TeamID     string `json:"team_id,omitempty" doc:"Apple only: the team id, letters and digits" rule:"idp_apple_id"`
	KeyID      string `json:"key_id,omitempty" doc:"Apple only: the id of the key, letters and digits" rule:"idp_apple_id"`
	PrivateKey string `json:"private_key,omitempty" doc:"Apple only, write only: the .p8 key, a PKCS#8 PEM of an EC P-256 key; left out, the stored key stays if client_id, team_id and key_id do, and a change of one needs a new one. It is checked on save and never returned" rule:"idp_private_key"`
}

type identityProviderBody struct {
	Provider    string `json:"provider" doc:"google, apple, microsoft, github, or the slug of a generic provider"`
	Type        string `json:"type" enum:"google,apple,microsoft,github,oidc,saml"`
	Enabled     bool   `json:"enabled"`
	ClientID    string `json:"client_id"`
	AllowSignUp bool   `json:"allow_sign_up"`

	AdditionalClientIDs []string `json:"additional_client_ids" doc:"the extra audiences of the native sign-in; empty if there are none"`

	DefaultRoles   []string `json:"default_roles" doc:"the roles of a user that a sign-in creates; empty if there are none"`
	AllowedDomains []string `json:"allowed_domains" doc:"the domains that may sign in; empty if every address may"`

	TeamID string `json:"team_id,omitempty" doc:"Apple only"`
	KeyID  string `json:"key_id,omitempty" doc:"Apple only"`

	MicrosoftTenant string `json:"microsoft_tenant,omitempty" doc:"Microsoft only"`

	Issuer      string   `json:"issuer,omitempty" doc:"generic providers only"`
	Scopes      []string `json:"scopes,omitempty" doc:"generic providers only"`
	ButtonLabel string   `json:"button_label,omitempty" doc:"generic providers only"`
	LinkByEmail bool     `json:"link_by_email,omitempty" doc:"generic providers only"`
	EmailTrust  string   `json:"email_trust,omitempty" enum:"claim,allowed_domains" doc:"generic providers only"`

	MetadataURL      string                `json:"metadata_url,omitempty" doc:"SAML only: the address that the metadata is fetched from; empty if it was pasted"`
	MetadataFetched  string                `json:"metadata_fetched_at,omitempty" doc:"SAML only: when the metadata was read, RFC 3339"`
	MetadataValidTo  string                `json:"metadata_valid_until,omitempty" doc:"SAML only: validUntil of the metadata, RFC 3339; empty if it has none"`
	SSOURL           string                `json:"sso_url,omitempty" doc:"SAML only: the single sign-on address of the identity provider, from the metadata"`
	Certificates     []samlCertificateBody `json:"certificates,omitempty" doc:"SAML only: the signing certificates that Tugra trusts for the provider, from the metadata"`
	EmailAttribute   string                `json:"email_attribute,omitempty" doc:"SAML only"`
	NameAttribute    string                `json:"name_attribute,omitempty" doc:"SAML only"`
	SubjectAttribute string                `json:"subject_attribute,omitempty" doc:"SAML only"`
	SPMetadataURL    string                `json:"sp_metadata_url,omitempty" doc:"SAML only, read only: the address of the metadata of Tugra as a service provider, which the administrator of the identity provider can import. It is public. A good entity id (client_id) is this address"`
	ACSURL           string                `json:"acs_url,omitempty" doc:"SAML only, read only: the assertion consumer service address to register at the identity provider (HTTP-POST binding), built from the public URL of Tugra. The entity id of Tugra is client_id"`

	ClientSecretSet bool `json:"client_secret_set" doc:"a client secret of Google, Microsoft, GitHub or of a generic provider is stored; it is never returned"`
	PrivateKeySet   bool `json:"private_key_set" doc:"an Apple private key is stored; it is never returned"`
	Locked          bool `json:"locked" doc:"defined by the configuration file, so it cannot be changed here"`

	RedirectURI string `json:"redirect_uri" doc:"read only: the address to register at the provider as the redirect or return URL; it is built from the public URL of Tugra"`

	NotificationURL string `json:"notification_url,omitempty" doc:"read only, Apple only: the address to enter as the server-to-server notification endpoint at Apple; it is built from the public URL of Tugra"`
}

type samlCertificateBody struct {
	Fingerprint string `json:"fingerprint" doc:"SHA-256 of the certificate, lower case hex"`
	NotAfter    string `json:"not_after,omitempty" doc:"the end of the certificate, RFC 3339"`
}

type identityProviderList struct {
	Items []identityProviderBody `json:"items" doc:"the providers that have settings, in the order of their names"`
}

type identityBody struct {
	ID           string `json:"id"`
	Provider     string `json:"provider" doc:"google, apple, microsoft, github, or the slug of a generic provider"`
	Email        string `json:"email,omitempty" doc:"the address that the provider gave at the last sign-in; for information only"`
	CreatedAt    string `json:"created_at" doc:"RFC 3339: when the identity was linked"`
	LastSignInAt string `json:"last_sign_in_at" doc:"RFC 3339"`
}

type passkeyBody struct {
	ID             string   `json:"id"`
	Name           string   `json:"name" doc:"what the user called the passkey"`
	CreatedAt      string   `json:"created_at" doc:"RFC 3339"`
	LastUsedAt     string   `json:"last_used_at,omitempty" doc:"RFC 3339; absent if it was never used"`
	Transports     []string `json:"transports" doc:"how the authenticator says it can be reached, for example internal, usb or hybrid"`
	BackupEligible bool     `json:"backup_eligible" doc:"a synced passkey: it can be on more than one device"`
	BackupState    bool     `json:"backup_state" doc:"the passkey is backed up now"`
	UserVerified   bool     `json:"user_verified" doc:"the authenticator verified the user (PIN or biometrics) when it was made"`
	CloneWarning   bool     `json:"clone_warning" doc:"a sign-in showed a counter that went back: the passkey may have been copied"`
}

type passkeyList struct {
	Items []passkeyBody `json:"items" doc:"the passkeys of the user, oldest first; never the key material"`
}

type identityList struct {
	Items []identityBody `json:"items" doc:"the identities that are linked to the user, oldest first"`
}

type userBody struct {
	ID       string         `json:"id"`
	Email    string         `json:"email,omitempty"`
	Username string         `json:"username,omitempty"`
	Name     string         `json:"name,omitempty"`
	Metadata map[string]any `json:"metadata" doc:"free-form object for application fields; at most 16 KiB"`
	State    string         `json:"state" enum:"invited,active,suspended,deleted"`
	// EmailVerified is false again after the address changes.
	EmailVerified bool `json:"email_verified"`
	// PhoneNumber is the number in E.164 form, left out if the user has none.
	PhoneNumber   string `json:"phone_number,omitempty" doc:"the phone number in E.164 form; left out if there is none"`
	PhoneVerified bool   `json:"phone_number_verified" doc:"the user typed the code that was sent to the number; false again after the number changes"`
	MFAEnabled    bool   `json:"mfa_enabled" doc:"the user has set up a second factor"`
	// RecoveryCodesLeft is a count and nothing else: nobody can read the codes.
	RecoveryCodesLeft int `json:"recovery_codes_left" doc:"how many recovery codes the user has left; 0 for a user without a second factor"`
	// PasskeyCount is a count and nothing else: nobody can read key material.
	PasskeyCount int      `json:"passkey_count" doc:"how many passkeys the user has"`
	Roles        []string `json:"roles,omitempty" doc:"only when a single user is read"`
}

type userList struct {
	Items []userBody `json:"items"`
	Next  string     `json:"next,omitempty"`
}

type sessionBody struct {
	ID           string `json:"id"`
	Type         string `json:"type" doc:"sso is a single sign-on session of a browser, client is the session of a client" enum:"sso,client"`
	ClientID     string `json:"client_id,omitempty" doc:"only for type client"`
	SSOSessionID string `json:"sso_session_id,omitempty" doc:"the single sign-on session that a client session belongs to; absent for a sign-in through the direct API. A client session with offline_access can outlive it"`
	CreatedAt    string `json:"created_at" doc:"RFC 3339, like the other times"`
	LastUsedAt   string `json:"last_used_at" doc:"when the browser or the client last used the session; a client uses it when it refreshes"`
	AuthTime     string `json:"auth_time" doc:"when the user signed in"`
	ExpiresAt    string `json:"expires_at" doc:"when the session stops working unless it is used before; the settings of the tenant decide"`
}

type sessionList struct {
	Items []sessionBody `json:"items"`
	Next  string        `json:"next,omitempty"`
}

type consentBody struct {
	ClientID   string   `json:"client_id"`
	ClientName string   `json:"client_name"`
	Scopes     []string `json:"scopes"`
	GrantedAt  string   `json:"granted_at" doc:"RFC 3339, like updated_at"`
	UpdatedAt  string   `json:"updated_at" doc:"when the user last granted a scope"`
}

type consentList struct {
	Items []consentBody `json:"items"`
}

type createUserBody struct {
	Email    string         `json:"email,omitempty" rule:"email_or_empty"`
	Username string         `json:"username,omitempty" rule:"username"`
	Name     string         `json:"name,omitempty" rule:"name"`
	Metadata map[string]any `json:"metadata,omitempty" rule:"metadata"`
	Password string         `json:"password,omitempty" doc:"without it the user is invited" rule:"password"`
}

type profileBody struct {
	Email    string         `json:"email,omitempty" rule:"email_or_empty"`
	Username string         `json:"username,omitempty" rule:"username"`
	Name     string         `json:"name,omitempty" rule:"name"`
	Metadata map[string]any `json:"metadata,omitempty" rule:"metadata"`
}

type stateBody struct {
	State string `json:"state" enum:"active,suspended"`
}

type passwordBody struct {
	Password string `json:"password" rule:"password"`
}

type roleInput struct {
	ID          string   `json:"id" doc:"1 to 64 lower case letters, digits and inner _.-" rule:"role_id"`
	Name        string   `json:"name,omitempty" rule:"name"`
	Permissions []string `json:"permissions" item:"role_permission" optional:"yes"`
}

type roleBody struct {
	roleInput
	Locked bool `json:"locked" doc:"the configuration file defines the role, so it cannot be changed or deleted here"`
}

type roleList struct {
	Items []roleBody `json:"items"`
	Next  string     `json:"next,omitempty"`
}

type updateRoleBody struct {
	Name        string   `json:"name,omitempty" rule:"name"`
	Permissions []string `json:"permissions" doc:"replaces the permissions of the role" item:"role_permission" optional:"yes"`
}

type permissionInput struct {
	Name string `json:"name" doc:"lower case letters, digits and _.:- up to 128 characters, without the tugra: prefix, and not . or .." rule:"permission"`
}

type permissionBody struct {
	permissionInput
	Locked bool `json:"locked" doc:"the configuration file defines the permission, so it cannot be deleted here"`
}

type permissionList struct {
	Items []permissionBody `json:"items"`
	Next  string           `json:"next,omitempty"`
}

type clientBody struct {
	ID            string   `json:"id"`
	Name          string   `json:"name,omitempty"`
	Audience      string   `json:"audience,omitempty" doc:"the aud claim of access tokens; the client id if empty"`
	Grants        []string `json:"grants" doc:"authorization_code, refresh_token, client_credentials or direct_sign_in"`
	Public        bool     `json:"public"`
	ManagementAPI bool     `json:"management_api" doc:"may request tokens for the management API; only a system administrator can change it"`
	Disabled      bool     `json:"disabled"`
	Roles         []string `json:"roles,omitempty" doc:"only when a single client is read"`
	Kind          string   `json:"kind" enum:"oidc,saml" doc:"oidc for an application of OpenID Connect; saml for one that signs in with SAML, which the SAML routes manage and which has none of the settings of this body"`

	RedirectURIs                     []string `json:"redirect_uris" doc:"where the authorization endpoint may send the browser back; https, or http for a loopback host; compared exactly, a loopback URI with any port"`
	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris" doc:"where the end session endpoint may send the browser; same rules as redirect_uris"`
	Scopes                           []string `json:"scopes" doc:"scopes the client may request: openid, profile, email, offline_access; openid is required, offline_access needs the refresh_token grant"`
	LoginURL                         string   `json:"login_url,omitempty" doc:"sends the browser to this application to sign in instead of the built-in page; needs login_client; only a system administrator can change it"`
	LoginClient                      string   `json:"login_client,omitempty" doc:"the confidential client of the tenant that completes a sign-in started at login_url"`
	BackchannelLogoutURI             string   `json:"backchannel_logout_uri,omitempty" doc:"where Tugra posts a logout token (OpenID Connect Back-Channel Logout 1.0) when a session of the client ends; https, or http for a loopback host if the operator allows it; only for addresses of the public network unless the operator allows the host; needs the authorization_code grant"`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required" doc:"the client needs the sid claim in the logout token; the token has it in any case; needs backchannel_logout_uri"`
	RequireConsent                   bool     `json:"require_consent" doc:"a user has to agree, on a page of Tugra, before the client gets tokens for them; needs the authorization_code grant and cannot be used with direct_sign_in"`
	PKCERequired                     bool     `json:"pkce_required" doc:"true for a public client: its authorization code needs a PKCE code challenge"`
	Locked                           bool     `json:"locked" doc:"the configuration file defines the client, so it cannot be changed or deleted here"`
}

type clientList struct {
	Items []clientBody `json:"items"`
	Next  string       `json:"next,omitempty"`
}

type createClientBody struct {
	ID            string   `json:"id" rule:"role_id"`
	Name          string   `json:"name,omitempty" rule:"name"`
	Audience      string   `json:"audience,omitempty" rule:"audience"`
	Grants        []string `json:"grants" item:"grant" optional:"yes" doc:"a client without grants can do nothing yet; the same as an empty list"`
	Public        bool     `json:"public,omitempty"`
	ManagementAPI bool     `json:"management_api,omitempty"`
	Disabled      bool     `json:"disabled,omitempty"`

	RedirectURIs                     []string `json:"redirect_uris,omitempty" rule:"uris" item:"uri"`
	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris,omitempty" rule:"uris" item:"uri"`
	Scopes                           []string `json:"scopes,omitempty" item:"scope"`
	LoginURL                         string   `json:"login_url,omitempty" rule:"uri_or_empty"`
	LoginClient                      string   `json:"login_client,omitempty" rule:"role_id_or_empty"`
	BackchannelLogoutURI             string   `json:"backchannel_logout_uri,omitempty" rule:"uri_or_empty"`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required,omitempty"`
	RequireConsent                   bool     `json:"require_consent,omitempty"`
}

type updateClientBody struct {
	Name          string   `json:"name,omitempty" rule:"name"`
	Audience      string   `json:"audience,omitempty" rule:"audience"`
	Grants        []string `json:"grants" item:"grant" optional:"yes"`
	Public        bool     `json:"public" optional:"yes"`
	ManagementAPI bool     `json:"management_api" optional:"yes"`
	Disabled      bool     `json:"disabled" optional:"yes"`

	RedirectURIs                     []string `json:"redirect_uris" rule:"uris" item:"uri" optional:"yes"`
	PostLogoutRedirectURIs           []string `json:"post_logout_redirect_uris" rule:"uris" item:"uri" optional:"yes"`
	Scopes                           []string `json:"scopes" item:"scope" optional:"yes"`
	LoginURL                         string   `json:"login_url" rule:"uri_or_empty" optional:"yes"`
	LoginClient                      string   `json:"login_client" rule:"role_id_or_empty" optional:"yes"`
	BackchannelLogoutURI             string   `json:"backchannel_logout_uri" rule:"uri_or_empty" optional:"yes"`
	BackchannelLogoutSessionRequired bool     `json:"backchannel_logout_session_required" optional:"yes"`
	RequireConsent                   bool     `json:"require_consent" optional:"yes"`
}

type secretBody struct {
	Slot   int16  `json:"slot" doc:"1 or 2; a client has at most two secrets, so they can be rotated"`
	Secret string `json:"secret" doc:"shown once; Tugra stores only a hash"`
}

type enrolmentCodeBody struct {
	Code      string `json:"code" doc:"eight digits, shown once; Tugra stores only a keyed hash; give it to the user, who types it where they set up the second factor"`
	ExpiresIn int    `json:"expires_in" doc:"seconds that the code works"`
}

type errorResponse struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

type invitationInput struct {
	Email     string   `json:"email" rule:"email"`
	Name      string   `json:"name,omitempty" doc:"only for a user that the invitation creates" rule:"name"`
	Roles     []string `json:"roles,omitempty" doc:"ids of the roles that the user gets; the caller must be able to assign each of them" item:"role_id"`
	ExpiresIn int64    `json:"expires_in_seconds,omitempty" doc:"how long the link works; 5 minutes to 30 days; the setting of the tenant if left out" rule:"invitation_ttl"`
}

type invitationBody struct {
	UserID    string   `json:"user_id"`
	Email     string   `json:"email"`
	Name      string   `json:"name"`
	Roles     []string `json:"roles"`
	CreatedAt string   `json:"created_at" doc:"when the link was sent, RFC 3339"`
	ExpiresAt string   `json:"expires_at" doc:"until when the link works, RFC 3339"`
}

type invitationList struct {
	Items []invitationBody `json:"items"`
	Next  string           `json:"next,omitempty" doc:"pass it as after to get the next page; absent on the last page"`
}

type meBody struct {
	Realm       string   `json:"realm" doc:"the tenant that issued the token, or system"`
	Subject     string   `json:"subject" doc:"the user id or the client id"`
	Type        string   `json:"type" enum:"user,client"`
	System      bool     `json:"system" doc:"the caller belongs to the system realm and manages every tenant and the instance"`
	Permissions []string `json:"permissions" doc:"the tugra: permissions the caller holds now, read from the database, not from the token; a system caller holds all of them"`
	// EveryPermission is what the settings that can take over any user ask for.
	EveryPermission bool   `json:"every_permission" doc:"the caller holds every tugra: permission, which changing the settings of email delivery and of external sign-in sources needs"`
	Token           string `json:"token,omitempty" doc:"the id of the personal access token that the caller used; absent for another credential. The permissions are those that the token names and the user holds now"`
}

type auditEventBody struct {
	ID      string         `json:"id" doc:"a decimal number; events are ordered by it, and it is the cursor"`
	At      string         `json:"at" doc:"RFC 3339"`
	Action  string         `json:"action" doc:"<object>.<verb>, see docs/audit.md"`
	Outcome string         `json:"outcome" enum:"success,failure,denied"`
	Actor   auditParty     `json:"actor"`
	Target  auditParty     `json:"target"`
	Details map[string]any `json:"details" doc:"small facts about the event. Some values were chosen by a caller: show them as text, never as markup. truncated: true means that details were left out"`
}

type auditParty struct {
	Type  string `json:"type" doc:"actor: user, client, scim, anonymous, configuration or command_line. target: the kind of object"`
	ID    string `json:"id"`
	Realm string `json:"realm,omitempty" doc:"actor only: where the actor is known, a tenant or system"`
}

type auditEventList struct {
	Items []auditEventBody `json:"items"`
	Next  string           `json:"next,omitempty"`
}
