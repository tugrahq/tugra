package social

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/saml"
)

// A SAML provider uses the same three steps as the others. The start is the same
// address, it only sends an authentication request instead of an authorization
// request. The assertion consumer service (ACS) is the callback: a cross-site
// POST, so the cookie that binds the flow to the browser does not come with it,
// as with Apple. It uses the state, not the cookie, and ends in a ticket that
// only the browser of the start can use at the last step. See
// docs/decisions.md, "SAML service provider".

// maxResponseForm is the largest form of the ACS: the response in base64, where
// URL encoding makes every character of the alphabet that is not a letter or a
// digit three bytes, and the other fields.
const maxResponseForm = saml.MaxResponse*3 + maxForm

var (
	badSignature = failure{reasonSignature, "access_denied"}
	badResponse  = failure{reasonResponse, "access_denied"}
	badAssertion = failure{reasonAssertion, "access_denied"}
	replayed     = failure{reasonReplay, "access_denied"}
)

// Metadata serves GET <issuer>/saml/<provider>/metadata: the metadata of Tugra
// as a service provider, for the administrator of the identity provider. It is
// public and holds nothing that is secret: the entity id and the address of the
// assertion consumer service. A provider that is turned off has it too, because
// the identity provider is set up before it is turned on.
func (e *Endpoint) Metadata(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	name := r.PathValue("provider")
	if !idpstore.Slug(name) {
		page.Error(w, http.StatusNotFound, i18n.M("common.not_found"), i18n.M("common.no_page"))
		return
	}
	if !e.allow(w, r, tenant, ratelimit.SocialCallback) {
		return
	}
	stored, err := e.o.Store.Get(r.Context(), tenant, name)
	if errors.Is(err, directory.ErrNotFound) || (err == nil && stored.SAML == nil) {
		page.Error(w, http.StatusNotFound, i18n.M("common.not_found"), i18n.M("common.no_page"))
		return
	}
	if err != nil {
		e.serverError(w, "cannot read the settings of an identity provider", tenant, err)
		return
	}
	doc, err := saml.SPMetadata(stored.ClientID, acsURL(issuerURL, name))
	if err != nil {
		e.serverError(w, "cannot make the metadata of a service provider", tenant, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(doc)
}

// acsURL is the address that the response goes to. It is built from the public
// URL and never from the request: it is the destination that the response has to
// name.
func acsURL(issuerURL, provider string) string {
	return issuerURL + login.SAMLPath + "/" + provider + "/acs"
}

// startSAML sends the browser to the identity provider with an authentication
// request. f has the flow; for a flow in link mode there is no sign-in request.
func (e *Endpoint) startSAML(w http.ResponseWriter, r *http.Request, f flow, cfg idpstore.Config, reauth bool, notBefore int64) {
	cfg, err := e.o.Store.RefreshSAML(r.Context(), f.tenant, cfg)
	if err != nil {
		e.o.Logger.Warn("cannot refresh the metadata of an identity provider", "provider", logsafe.Clean(f.provider), "class", metadataClass(err))
	}
	if cfg.SAML.Expired(time.Now()) {
		e.end(w, r, f, unavailable)
		return
	}
	id := saml.NewRequestID()
	cookie, cookieID := random(32), "social-"+hex.EncodeToString([]byte(random(6)))
	sealed, err := e.seal(f.tenant, "social_state", secrets{Request: f.request, SAMLRequest: id})
	var state string
	if err == nil {
		var data []byte
		data, err = json.Marshal(stateData{
			Provider: f.provider, Origin: f.origin, Sealed: sealed, Cookie: cookieID, Binding: hashOf(cookie), Link: f.link, SAML: true, NotBefore: notBefore,
		})
		if err == nil {
			state, err = e.o.Tokens.Issue(r.Context(), onetime.Params{Tenant: f.tenant, Purpose: PurposeState, Subject: f.provider, TTL: stateTTL, Data: data})
		}
	}
	if err != nil {
		e.serverError(w, "cannot store the state of a sign-in", f.tenant, err)
		return
	}
	doc, err := saml.AuthnRequest(saml.Request{
		ID: id, SPEntityID: cfg.ClientID, ACSURL: acsURL(f.issuerURL, f.provider), SSOURL: cfg.SAML.SSOURL, ForceAuthn: reauth,
	})
	var to string
	if err == nil {
		to, err = saml.RedirectURL(cfg.SAML.SSOURL, doc, state)
	}
	if err != nil {
		e.serverError(w, "cannot build the request to an identity provider", f.tenant, err)
		return
	}
	http.SetCookie(w, e.o.SSO.Cookies().Binding(f.tenant, cookieID, cookie, stateTTL))
	page.Headers(w)
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
}

// metadataClass is the class of a failure to get metadata, for the log.
func metadataClass(err error) string {
	var m *idpstore.ErrMetadata
	if errors.As(err, &m) {
		return string(m.Class)
	}
	return "other"
}

// ACS serves POST <issuer>/login/saml/<provider>/acs: the response of the
// identity provider. It trusts nothing before the state is used up, checks the
// response against the request that the state names, and signs nobody in: the
// browser gets a ticket that the next step checks against the binding cookie.
func (e *Endpoint) ACS(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	name := r.PathValue("provider")
	if !idpstore.Slug(name) {
		page.Error(w, http.StatusNotFound, i18n.M("common.not_found"), i18n.M("common.no_page"))
		return
	}
	if !e.allow(w, r, tenant, ratelimit.SocialCallback) {
		e.countFlow(flow{provider: name, saml: true}, reasonRate)
		return
	}
	values, ok := readFormLimit(w, r, maxResponseForm)
	if !ok {
		return
	}
	relay, ok := single(values, "RelayState")
	if !ok || relay == "" {
		e.refuseState(w, r, tenant, name)
		return
	}
	used, err := e.o.Tokens.Consume(r.Context(), tenant, PurposeState, relay)
	var data stateData
	var inside secrets
	if err == nil {
		err = json.Unmarshal(used.Data, &data)
	}
	if err == nil {
		err = e.open(tenant, "social_state", data.Sealed, &inside)
	}
	if errors.Is(err, onetime.ErrInvalid) || (err == nil && (data.Provider != name || !data.SAML || inside.SAMLRequest == "")) {
		e.refuseState(w, r, tenant, name)
		return
	}
	if err != nil {
		e.serverError(w, "cannot read the state of a sign-in", tenant, err)
		return
	}
	f := flow{tenant: tenant, issuerURL: issuerURL, provider: name, origin: data.Origin, request: inside.Request, cookie: data.Cookie, link: data.Link, saml: true}
	response, ok := single(values, "SAMLResponse")
	if !ok || response == "" {
		e.end(w, r, f, badResponse)
		return
	}
	cfg, fail := e.settings(r, f)
	if fail != nil {
		e.end(w, r, f, *fail)
		return
	}
	if cfg.SAML == nil || cfg.SAML.Expired(time.Now()) {
		e.end(w, r, f, unavailable)
		return
	}
	certs, err := cfg.SAML.Parsed()
	if err != nil || len(certs) == 0 {
		e.o.Logger.Error("cannot read the certificates of an identity provider", "tenant", logsafe.Clean(tenant), "provider", name)
		e.end(w, r, f, misconfig)
		return
	}
	if len(saml.StrongCertificates(certs)) == 0 {
		e.o.Logger.Error("the certificates of an identity provider have RSA keys under 2048 bits: get new metadata from the provider", "tenant", logsafe.Clean(tenant), "provider", logsafe.Clean(name))
		e.end(w, r, f, misconfig)
		return
	}
	assertion, err := saml.Validate(saml.Settings{
		IdPEntityID: cfg.Issuer, SPEntityID: cfg.ClientID, ACSURL: acsURL(issuerURL, name), Certificates: certs,
	}, response, inside.SAMLRequest)
	if err != nil {
		e.end(w, r, f, responseFailure(err))
		return
	}
	who, err := assertion.Identity(saml.AttributeNames{Email: cfg.SAML.EmailAttribute, Name: cfg.SAML.NameAttribute, Subject: cfg.SAML.SubjectAttribute})
	if err != nil {
		e.end(w, r, f, badAssertion)
		return
	}
	fresh, err := e.o.Store.UseAssertion(r.Context(), tenant, name, cfg.Issuer, assertion.ID, assertion.ExpiresAt)
	if err != nil {
		e.o.Logger.Error("cannot record an assertion", "tenant", logsafe.Clean(tenant), "error", err.Error())
		e.end(w, r, f, internalFail)
		return
	}
	if !fresh {
		e.end(w, r, f, replayed)
		return
	}
	// A SAML response has no email_verified: the address is verified only if the
	// administrator vouches for its domain (email_trust), which conclude applies.
	claims := idp.Claims{Subject: who.Subject, Name: idp.CleanName(who.Name), AuthTime: assertion.AuthnInstant, Expires: assertion.ExpiresAt}
	if who.Email != "" {
		claims.Email = identity.Normalize(who.Email)
	}
	if data.Link != nil {
		e.linkTicket(w, r, f, data, claims, cfg.Issuer)
		return
	}
	e.conclude(w, r, f, cfg, data, inside, claims, true)
}

// refuseState ends a request whose state is missing, used, expired or not the
// state of a SAML start of this provider. It says nothing about why.
func (e *Endpoint) refuseState(w http.ResponseWriter, r *http.Request, tenant, name string) {
	e.countFlow(flow{provider: name, saml: true}, reasonState)
	e.audit(r, flow{tenant: tenant, provider: name}, "", reasonState)
	unusable(w)
}

// responseFailure maps the classes of package saml to failures. The text of the
// error is never shown or kept: it names no value of the response.
func responseFailure(err error) failure {
	switch {
	case errors.Is(err, saml.ErrSignature):
		return badSignature
	case errors.Is(err, saml.ErrStatus):
		return denied
	case errors.Is(err, saml.ErrMalformed), errors.Is(err, saml.ErrStructure), errors.Is(err, saml.ErrUnsupported):
		return badResponse
	}
	return badAssertion
}
