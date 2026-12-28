package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/emailverify"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/invitation"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/passwordreset"
	"github.com/tugrahq/tugra/internal/phone"
	"github.com/tugrahq/tugra/internal/samlidp"
	"github.com/tugrahq/tugra/internal/secheaders"
	"github.com/tugrahq/tugra/internal/signin"
)

const (
	jwksPath      = "/.well-known/jwks.json"
	discoveryPath = "/.well-known/openid-configuration"
	// Verifiers that meet an unknown key id fetch the keys again.
	cacheControl = "public, max-age=300"
)

// PublicKeys returns the keys of a tenant or of the system realm, and
// keys.ErrNotFound for a tenant that does not exist.
type PublicKeys func(ctx context.Context, tenant string) (jose.JSONWebKeySet, error)

// IssuerHandler answers a request to one issuer.
type IssuerHandler func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string)

// claimsSupported are the claims that the ID token and UserInfo can hold.
var claimsSupported = []string{
	"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "sid", "at_hash",
	"name", "preferred_username", "roles", "permissions", "metadata", "email", "email_verified", "phone_number", "phone_number_verified",
}

type discoveryDocument struct {
	Issuer        string `json:"issuer"`
	JWKSURI       string `json:"jwks_uri"`
	TokenEndpoint string `json:"token_endpoint"`
	// RevocationEndpoint is left out when the server has none.
	RevocationEndpoint            string   `json:"revocation_endpoint,omitempty"`
	RevocationEndpointAuthMethods []string `json:"revocation_endpoint_auth_methods_supported,omitempty"`
	GrantTypes                    []string `json:"grant_types_supported"`
	AuthMethods                   []string `json:"token_endpoint_auth_methods_supported"`
	SubjectTypes                  []string `json:"subject_types_supported"`
	SigningAlgorithms             []string `json:"id_token_signing_alg_values_supported"`

	// The authorization code flow. It is left out until the token endpoint can
	// finish the flow, so that a release never advertises what does not work.
	AuthorizationEndpoint string   `json:"authorization_endpoint,omitempty"`
	UserInfoEndpoint      string   `json:"userinfo_endpoint,omitempty"`
	EndSessionEndpoint    string   `json:"end_session_endpoint,omitempty"`
	ScopesSupported       []string `json:"scopes_supported,omitempty"`
	ClaimsSupported       []string `json:"claims_supported,omitempty"`
	ResponseTypes         []string `json:"response_types_supported,omitempty"`
	ResponseModes         []string `json:"response_modes_supported,omitempty"`
	CodeChallengeMethods  []string `json:"code_challenge_methods_supported,omitempty"`
	UILocales             []string `json:"ui_locales_supported,omitempty"`
	PromptValues          []string `json:"prompt_values_supported,omitempty"`
	ClaimTypes            []string `json:"claim_types_supported,omitempty"`
	// OpenID Connect Back-Channel Logout 1.0, section 2.1.
	BackchannelLogoutSupported        *bool `json:"backchannel_logout_supported,omitempty"`
	BackchannelLogoutSessionSupported *bool `json:"backchannel_logout_session_supported,omitempty"`
	RequestParameter                  *bool `json:"request_parameter_supported,omitempty"`
	RequestURIParameter               *bool `json:"request_uri_parameter_supported,omitempty"`
	ClaimsParameter                   *bool `json:"claims_parameter_supported,omitempty"`
}

// allowOrigin lets a page read the public documents of a tenant if it is at the
// origin of a redirect URI of one of the tenant's clients. The answers differ by
// origin, so they say so. The documents are meant for other origins, so they
// are not kept from no-CORS loads either (Cross-Origin-Resource-Policy). The
// system realm has no such clients.
func allowOrigin(w http.ResponseWriter, r *http.Request, o Options, logger *slog.Logger, realm string) {
	if realm == directory.SystemTenant {
		return
	}
	secheaders.ReadableByOtherOrigins(w.Header())
	if o.AllowOrigin == nil {
		return
	}
	w.Header().Add("Vary", "Origin")
	origin := r.Header.Get("Origin")
	if origin == "" {
		return
	}
	allowed, err := o.AllowOrigin(r.Context(), realm, origin)
	if err != nil {
		logger.Error("cannot check the origin", "tenant", logsafe.Clean(realm), "error", err.Error())
		return
	}
	if allowed {
		w.Header().Set("Access-Control-Allow-Origin", origin)
	}
}

// issuers adds the routes of every issuer: one per tenant under /t/, and one for
// the system realm.
func issuers(mux *http.ServeMux, o Options, logger *slog.Logger) {
	publicURL, publicKeys := o.PublicURL, o.PublicKeys
	secure := strings.HasPrefix(publicURL, "https://")
	// tenantOnly serves path below the issuer of every tenant.
	tenantOnly := func(method, path string, serve IssuerHandler) {
		mux.HandleFunc(method+" /t/{tenant}"+path, func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("tenant")
			if identity.TenantID(id) != nil { // includes the reserved id of the system realm
				http.NotFound(w, r)
				return
			}
			w, r = page.Localized(w, r, secure)
			serve(w, r, id, publicURL+"/t/"+id)
		})
	}
	// pages puts the branding of the tenant on the pages that serve answers with.
	pages := func(serve IssuerHandler) IssuerHandler {
		if o.Branding == nil || serve == nil {
			return serve
		}
		return func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
			serve(page.Branded(w, func() page.Brand {
				brand, err := o.Branding(r.Context(), tenant)
				// A page without the branding is better than none.
				if err != nil && !errors.Is(err, directory.ErrNotFound) {
					logger.Error("cannot read the branding", "tenant", logsafe.Clean(tenant), "error", err.Error())
				}
				return brand
			}), r, tenant, issuerURL)
		}
	}
	// handle serves path below every issuer.
	handle := func(method, path string, serve IssuerHandler) {
		tenantOnly(method, path, serve)
		mux.HandleFunc(method+" /system"+path, func(w http.ResponseWriter, r *http.Request) {
			w, r = page.Localized(w, r, secure)
			serve(w, r, directory.SystemTenant, publicURL+"/system")
		})
	}
	// document serves a public JSON document of an issuer that exists.
	document := func(path string, build func(ctx context.Context, realm, issuerURL string, set jose.JSONWebKeySet) (any, error)) {
		handle(http.MethodGet, path, func(w http.ResponseWriter, r *http.Request, realm, issuerURL string) {
			set, err := publicKeys(r.Context(), realm)
			if errors.Is(err, keys.ErrNotFound) {
				http.NotFound(w, r)
				return
			}
			if err != nil {
				logger.Error("cannot read signing keys", "tenant", logsafe.Clean(realm), "error", err.Error())
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			body, err := build(r.Context(), realm, issuerURL, set)
			if err != nil {
				logger.Error("cannot build the document", "tenant", logsafe.Clean(realm), "error", err.Error())
				http.Error(w, "internal server error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", cacheControl)
			allowOrigin(w, r, o, logger, realm)
			if err := json.NewEncoder(w).Encode(body); err != nil {
				logger.Debug("cannot write response", "error", err.Error())
			}
		})
	}
	document(jwksPath, func(_ context.Context, _, _ string, set jose.JSONWebKeySet) (any, error) { return set, nil })
	document(discoveryPath, func(ctx context.Context, realm, issuerURL string, _ jose.JSONWebKeySet) (any, error) {
		doc := discoveryDocument{
			Issuer:            issuerURL,
			JWKSURI:           issuerURL + jwksPath,
			TokenEndpoint:     issuerURL + oauth.TokenPath,
			GrantTypes:        []string{directory.GrantClientCredentials, directory.GrantRefreshToken},
			AuthMethods:       []string{"client_secret_basic", "client_secret_post"},
			SubjectTypes:      []string{"public"},
			SigningAlgorithms: []string{string(jose.RS256)},
		}
		// Only tenants have an authorization endpoint.
		if o.AdvertiseCodeFlow && realm != directory.SystemTenant {
			no := false
			public := false
			if o.HasPublicClients != nil {
				var err error
				if public, err = o.HasPublicClients(ctx, realm); err != nil {
					return nil, err
				}
			}
			if public {
				doc.AuthMethods = append(doc.AuthMethods, "none")
			}
			doc.GrantTypes = append([]string{directory.GrantAuthorizationCode}, doc.GrantTypes...)
			doc.AuthorizationEndpoint = issuerURL + oauth.AuthorizePath
			doc.ResponseTypes = []string{"code"}
			doc.ResponseModes = []string{"query"}
			doc.CodeChallengeMethods = []string{"S256"}
			doc.UILocales = i18n.Supported()
			doc.PromptValues = []string{"none", "login", "consent"}
			doc.ClaimTypes = []string{"normal"}
			doc.ScopesSupported = slices.Clone(directory.Scopes)
			doc.ClaimsSupported = claimsSupported
			if o.UserInfo != nil {
				doc.UserInfoEndpoint = issuerURL + oauth.UserInfoPath
			}
			if o.Logout != nil {
				doc.EndSessionEndpoint = issuerURL + oauth.LogoutPath
			}
			doc.RequestParameter, doc.RequestURIParameter, doc.ClaimsParameter = &no, &no, &no
			if o.BackchannelLogout {
				yes := true
				doc.BackchannelLogoutSupported, doc.BackchannelLogoutSessionSupported = &yes, &yes
			}
		}
		if o.Revoke != nil {
			doc.RevocationEndpoint = issuerURL + oauth.RevokePath
			doc.RevocationEndpointAuthMethods = slices.Clone(doc.AuthMethods)
		}
		return doc, nil
	})
	handle(http.MethodPost, oauth.TokenPath, o.Token)
	if o.Revoke != nil {
		handle(http.MethodPost, oauth.RevokePath, o.Revoke)
	}
	handle(http.MethodPost, signin.Path, o.SignIn)
	handle(http.MethodPost, signin.SignOutPath, o.SignOut)
	handle(http.MethodPost, signin.ChangePasswordPath, o.ChangePassword)
	for path, h := range map[string]IssuerHandler{
		signin.MFAPath: o.SignInMFA, signin.MFAEnrollPath: o.SignInMFAEnroll, signin.MFAConfirmPath: o.SignInMFAConfirm,
		signin.SelfEnrollPath: o.MFAEnroll, signin.SelfConfirmPath: o.MFAConfirm, signin.SelfRemovePath: o.MFARemove, signin.SelfRecoveryPath: o.MFARecoveryCodes,
		signin.MFAEnrolCodePath: o.SignInMFAEnrolCode, signin.SelfEnrolCodePath: o.MFAEnrolCode,
		signin.PasskeyOptionsPath: o.SignInPasskeyOptions, signin.PasskeyPath: o.SignInPasskey, signin.MFAPasskeyPath: o.SignInMFAPasskey,
		signin.SocialPath: o.SignInSocial, signin.SocialNoncePath: o.SignInSocialNonce,
	} {
		if h != nil {
			handle(http.MethodPost, path, h)
		}
	}
	if o.Authorize != nil {
		tenantOnly(http.MethodGet, oauth.AuthorizePath, pages(o.Authorize))
		tenantOnly(http.MethodPost, oauth.AuthorizePath, pages(o.Authorize))
	}
	if o.Consent != nil && o.ConsentSubmit != nil {
		tenantOnly(http.MethodGet, oauth.ConsentPath, pages(o.Consent))
		tenantOnly(http.MethodPost, oauth.ConsentPath, pages(o.ConsentSubmit))
	}
	if o.LoginChallenge != nil && o.AcceptLogin != nil && o.RejectLogin != nil && o.CompleteLogin != nil {
		tenantOnly(http.MethodGet, oauth.LoginChallengePath, o.LoginChallenge)
		tenantOnly(http.MethodPost, oauth.LoginChallengePath+"/accept", o.AcceptLogin)
		tenantOnly(http.MethodPost, oauth.LoginChallengePath+"/reject", o.RejectLogin)
		tenantOnly(http.MethodGet, oauth.LoginCompletePath, pages(o.CompleteLogin))
	}
	if o.Logout != nil {
		tenantOnly(http.MethodGet, oauth.LogoutPath, pages(o.Logout))
		tenantOnly(http.MethodPost, oauth.LogoutPath, pages(o.Logout))
	}
	if o.UserInfo != nil {
		tenantOnly(http.MethodGet, oauth.UserInfoPath, o.UserInfo)
		tenantOnly(http.MethodPost, oauth.UserInfoPath, o.UserInfo)
		if o.UserInfoPreflight != nil {
			tenantOnly(http.MethodOptions, oauth.UserInfoPath, o.UserInfoPreflight)
		}
	}
	// Browsers ask before they call the token endpoint from another origin.
	if o.TokenPreflight != nil {
		tenantOnly(http.MethodOptions, oauth.TokenPath, o.TokenPreflight)
		if o.Revoke != nil {
			tenantOnly(http.MethodOptions, oauth.RevokePath, o.TokenPreflight)
		}
	}
	if o.VerifyEmailPage != nil && o.VerifyEmailSubmit != nil {
		tenantOnly(http.MethodGet, emailverify.Path, pages(o.VerifyEmailPage))
		tenantOnly(http.MethodPost, emailverify.Path, pages(o.VerifyEmailSubmit))
	}
	if o.ForgotPasswordPage != nil && o.ForgotPasswordSubmit != nil && o.ResetPasswordPage != nil && o.ResetPasswordSubmit != nil {
		tenantOnly(http.MethodGet, passwordreset.RequestPath, pages(o.ForgotPasswordPage))
		tenantOnly(http.MethodPost, passwordreset.RequestPath, pages(o.ForgotPasswordSubmit))
		tenantOnly(http.MethodGet, passwordreset.Path, pages(o.ResetPasswordPage))
		tenantOnly(http.MethodPost, passwordreset.Path, pages(o.ResetPasswordSubmit))
	}
	if o.InvitationPage != nil && o.InvitationSubmit != nil {
		tenantOnly(http.MethodGet, invitation.Path, pages(o.InvitationPage))
		tenantOnly(http.MethodPost, invitation.Path, pages(o.InvitationSubmit))
	}
	if o.AcceptInvitation != nil {
		tenantOnly(http.MethodPost, signin.AcceptInvitationPath, o.AcceptInvitation)
	}
	// The system realm has no email flows.
	if o.PasswordReset != nil {
		tenantOnly(http.MethodPost, signin.PasswordResetPath, o.PasswordReset)
	}
	// The pages of the browser flow belong to tenants. The system realm has none.
	if o.LoginPage != nil && o.LoginSubmit != nil {
		tenantOnly(http.MethodGet, login.Path, pages(o.LoginPage))
		tenantOnly(http.MethodPost, login.Path, pages(o.LoginSubmit))
	}
	if o.SocialStart != nil && o.SocialCallback != nil && o.SocialContinue != nil {
		// The literal path of the last step wins over the provider of the first.
		tenantOnly(http.MethodGet, login.SocialPath+"/continue", pages(o.SocialContinue))
		tenantOnly(http.MethodGet, login.SocialPath+"/{provider}", pages(o.SocialStart))
		tenantOnly(http.MethodGet, login.SocialPath+"/{provider}/callback", pages(o.SocialCallback))
		tenantOnly(http.MethodPost, login.SocialPath+"/{provider}/callback", pages(o.SocialCallback))
		if o.SAMLACS != nil {
			tenantOnly(http.MethodPost, login.SAMLPath+"/{provider}/acs", pages(o.SAMLACS))
		}
	}
	if o.SAMLMetadata != nil {
		tenantOnly(http.MethodGet, login.SAMLMetadataPath+"/{provider}/metadata", pages(o.SAMLMetadata))
	}
	if o.SAMLIdPMetadata != nil {
		tenantOnly(http.MethodGet, samlidp.Path+"/{client}/idp-metadata", pages(o.SAMLIdPMetadata))
	}
	if o.SAMLSSO != nil {
		tenantOnly(http.MethodGet, samlidp.Path+"/{client}/sso", pages(o.SAMLSSO))
	}
	if o.SocialNotify != nil {
		tenantOnly(http.MethodPost, login.SocialPath+"/apple/notifications", o.SocialNotify)
	}
	if o.LoginMFAPage != nil && o.LoginMFASubmit != nil {
		tenantOnly(http.MethodGet, login.MFAPath, pages(o.LoginMFAPage))
		tenantOnly(http.MethodPost, login.MFAPath, pages(o.LoginMFASubmit))
	}
	if o.AccountMFAPage != nil && o.AccountMFASubmit != nil {
		tenantOnly(http.MethodGet, login.AccountPath, pages(o.AccountMFAPage))
		tenantOnly(http.MethodPost, login.AccountPath, pages(o.AccountMFASubmit))
	}
	if o.AccountPhonePage != nil && o.AccountPhoneSubmit != nil {
		tenantOnly(http.MethodGet, phone.Path, pages(o.AccountPhonePage))
		tenantOnly(http.MethodPost, phone.Path, pages(o.AccountPhoneSubmit))
	}
	if o.AccountPage != nil && o.AccountSubmit != nil {
		tenantOnly(http.MethodGet, login.HomePath, pages(o.AccountPage))
		tenantOnly(http.MethodPost, login.HomePath, pages(o.AccountSubmit))
	}
}
