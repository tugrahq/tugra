package idp

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Microsoft is the Microsoft identity platform (personal accounts and the work
// and school accounts of Entra ID) at login.microsoftonline.com. It is a fixed
// provider like Google: the endpoints are constants, and no setting names
// another host. The tenant setting only chooses the directory in the path of
// the authorization and token endpoints, and it is checked against the tid
// claim of the ID token.

const microsoftScopes = "openid email profile"

// MicrosoftPersonalTenant is the tid of the tokens of personal Microsoft
// accounts (outlook.com, live.com and others).
const MicrosoftPersonalTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"

var directoryID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// The values of the tenant setting that are not the id of a directory.
const (
	MicrosoftCommon        = "common"
	MicrosoftOrganizations = "organizations"
	MicrosoftConsumers     = "consumers"
)

// ValidMicrosoftTenant says whether s is a value of the tenant setting: common,
// organizations, consumers, or the id of a directory in lower case.
func ValidMicrosoftTenant(s string) bool {
	switch s {
	case MicrosoftCommon, MicrosoftOrganizations, MicrosoftConsumers:
		return true
	}
	return directoryID.MatchString(s)
}

// MicrosoftMultiTenant says whether the setting lets in people of directories
// that the administrator does not know: common and organizations. The address
// of such a person says nothing about who they are, so the tenant has to list
// the domains that may sign in.
func MicrosoftMultiTenant(s string) bool {
	return s == MicrosoftCommon || s == MicrosoftOrganizations
}

// microsoftTenantMatches says whether a token of the directory tid may sign in
// under the setting.
func microsoftTenantMatches(setting, tid string) bool {
	if !directoryID.MatchString(tid) {
		return false
	}
	switch setting {
	case MicrosoftCommon:
		return true
	case MicrosoftOrganizations:
		return tid != MicrosoftPersonalTenant
	case MicrosoftConsumers:
		return tid == MicrosoftPersonalTenant
	}
	return directoryID.MatchString(setting) && tid == setting
}

// microsoftVerified says whether the address of a token counts as verified. The
// email claim of a work account is set by the administrator of its directory
// and says nothing about who owns the address: it counts only with xms_edov
// (the directory proved that it owns the domain) or an email_verified claim.
// A personal account is an address that Microsoft made its owner prove.
func microsoftVerified(c rawClaims) bool {
	if c.email == "" {
		return false
	}
	return c.emailVerified || c.xmsEdov || c.tid == MicrosoftPersonalTenant
}

// NewMicrosoft returns the Microsoft provider with the given endpoints (use the
// constants of Default in production). client nil means NewClient().
func NewMicrosoft(ep Endpoints, client *http.Client, opts ...Option) Provider {
	p := newProvider("microsoft", "query", microsoftScopes, true, url.Values{"prompt": {"select_account"}}, ep, client, collect(opts))
	// auth_time is an optional claim of Entra ID: the app registration has to
	// add it, or a request for a fresh sign-in is refused.
	p.reauth, p.provesAuthTime = freshSignIn(), true
	p.ver.msIssuer = ep.IssuerTemplate
	p.ver.algs = rs256
	p.clientAuth = func(cfg ClientConfig, form url.Values, _ http.Header) error {
		if len(cfg.ClientSecret) == 0 {
			return ErrBadClient
		}
		form.Set("client_secret", string(cfg.ClientSecret))
		return nil
	}
	return p
}

// atTenant puts the tenant setting into an endpoint of the provider. An
// endpoint without {tenant} is returned as it is. It says false for a setting
// that is not valid, so that no other text can reach the path.
func atTenant(endpoint, tenant string) (string, bool) {
	if !strings.Contains(endpoint, "{tenant}") {
		return endpoint, true
	}
	if !ValidMicrosoftTenant(tenant) {
		return "", false
	}
	return strings.ReplaceAll(endpoint, "{tenant}", tenant), true
}
