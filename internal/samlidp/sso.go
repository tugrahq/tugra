package samlidp

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/sso"
)

// stateMarker names, in the data of a stored sign-in request, that the request
// is one of a SAML application and not of OpenID Connect.
const stateMarker = "saml_sso"

// IsRequest says that the data of a stored sign-in request is one that this
// package made, so that the continuation of the sign-in page is ours.
func IsRequest(data []byte) bool {
	v, err := url.ParseQuery(string(data))
	return err == nil && v.Get(stateMarker) == "1"
}

// The reasons of a failed single sign-on, as the audit event names them.
const (
	reasonUnknownSP    = "unknown_sp"
	reasonBadRequest   = "bad_request"
	reasonACSMismatch  = "acs_mismatch"
	reasonNotAllowed   = "not_allowed"
	reasonEmail        = "email_not_verified"
	reasonCertificate  = "certificate_expired"
	reasonSignature    = "signature_invalid"
	reasonNameIDTaken  = "name_id_conflict"
	reasonBadValue     = "bad_value"
	reasonStatus       = "refused"
	reasonServerError  = "server_error"
	maxRequestSkew     = 5 * time.Minute
	unspecifiedNameID  = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
	genericDeniedTitle = "Cannot sign in"
)

var postPage = page.MustParse(`{{define "content"}}<h1>Signing you in</h1>
<p>You are being sent back to the application. If nothing happens, press the button.</p>
<form id="post-form" method="post" action="{{.Action}}">
<input type="hidden" name="SAMLResponse" value="{{.Response}}">{{if .RelayState}}
<input type="hidden" name="RelayState" value="{{.RelayState}}">{{end}}
<button type="submit">Continue</button>
</form>{{end}}`)

type postData struct{ Action, Response, RelayState string }

func (e *Endpoint) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// request is what is known of a request that has passed every check on its own.
type request struct {
	id, relay string
	acs       string
	forceAuthn,
	passive bool
	nameIDOK  bool // the format that the request asks for can be given
	contextOK bool
}

// SSO serves GET <issuer>/saml/<client>/sso: the single sign-on service. The
// request comes by the HTTP-Redirect binding and the answer goes by POST to a
// registered address of the application. It answers with a page, and never
// redirects or posts anywhere before the request has proved that it names an
// address that the administrator registered.
func (e *Endpoint) SSO(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	id := r.PathValue("client")
	if !e.allow(w, r, tenant) {
		return
	}
	req, err := saml.ParseSSORequest(r.URL.RawQuery, e.now(), maxRequestSkew)
	if err != nil {
		e.failure(w, r, tenant, id, reasonBadRequest, http.StatusBadRequest, "The request is not valid. Go back to the application and start again.")
		return
	}
	c, err := directory.GetSAMLClient(r.Context(), e.Service.Pool, tenant, id)
	if errors.Is(err, directory.ErrNotFound) || (err == nil && c.Disabled) {
		e.failure(w, r, tenant, "", reasonUnknownSP, http.StatusNotFound, "The application is not known here.")
		return
	}
	if err != nil {
		e.serverError(w, r, tenant, id, "cannot read the SAML client", err)
		return
	}
	ssoURL := SSOURL(issuerURL, c.ID)
	acs, ok := e.check(w, r, tenant, c, req, ssoURL)
	if !ok {
		return
	}
	in := request{id: req.ID, relay: req.RelayState, acs: acs, forceAuthn: req.ForceAuthn, passive: req.IsPassive}

	// Answers that need no sign-in, as a response to the registered address.
	switch {
	case !req.AuthnContextOK:
		e.statusPost(w, r, tenant, issuerURL, c, in, saml.StatusNoAuthnContext)
		return
	case req.NameIDFormat != "" && !req.AllowCreate && req.NameIDFormat != unspecifiedNameID && req.NameIDFormat != nameIDFormatOf(c):
		e.statusPost(w, r, tenant, issuerURL, c, in, saml.StatusInvalidNameIDPolicy)
		return
	}

	session, err := e.Sessions.FromRequest(r.Context(), r, tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		e.serverError(w, r, tenant, id, "cannot read the single sign-on session", err)
		return
	}
	usable := err == nil && !req.ForceAuthn
	if usable && !session.UsedSecondFactor() {
		step, err := e.Second.Needs(r.Context(), tenant, session.UserID)
		if err != nil {
			e.serverError(w, r, tenant, id, "cannot read the second factor", err)
			return
		}
		usable = step == login.StepNone
	}
	if usable && session.UsedSecondFactor() {
		stepUp, err := e.stepUp(r.Context(), tenant, session.UserID)
		if err != nil {
			e.serverError(w, r, tenant, id, "cannot read the sign-in context", err)
			return
		}
		usable = !stepUp
	}
	switch {
	case usable:
		if err := e.Sessions.Touch(r.Context(), tenant, session.ID); err != nil {
			e.Logger.Warn("cannot touch the single sign-on session", "tenant", logsafe.Clean(tenant), "error", err.Error())
		}
		e.issue(w, r, tenant, issuerURL, c, in, session)
	case req.IsPassive:
		e.statusPost(w, r, tenant, issuerURL, c, in, saml.StatusNoPassive)
	default:
		e.signIn(w, r, tenant, issuerURL, c, in)
	}
}

// check compares the request with the application as it is registered now: the
// issuer is its entity id, the destination is this address, the address of the
// response is one that is registered (equal, byte for byte), and a signature is
// there and good if the application is set to sign. It answers and is not ok if
// one fails. It returns the address that the response goes to.
func (e *Endpoint) check(w http.ResponseWriter, r *http.Request, tenant string, c directory.SAMLClient, req saml.SSORequest, ssoURL string) (string, bool) {
	if req.Issuer != c.EntityID {
		e.failure(w, r, tenant, c.ID, reasonBadRequest, http.StatusBadRequest, "The request comes from another application than the one that this address is for.")
		return "", false
	}
	if req.Destination != "" && req.Destination != ssoURL || (req.Destination == "" && c.RequireSignedRequests) {
		e.failure(w, r, tenant, c.ID, reasonBadRequest, http.StatusBadRequest, "The request is for another address.")
		return "", false
	}
	if c.RequireSignedRequests {
		certs, err := parseCertificates(c.Certificates)
		if err != nil || !req.Signed || saml.VerifyRedirectSignature(r.URL.RawQuery, certs) != nil {
			e.failure(w, r, tenant, c.ID, reasonSignature, http.StatusBadRequest, "The request is not signed as this application requires.")
			return "", false
		}
	}
	acs := c.DefaultACS
	if req.ACSURL != "" {
		if !slices.Contains(c.ACSURLs, req.ACSURL) {
			e.failure(w, r, tenant, c.ID, reasonACSMismatch, http.StatusBadRequest, "The request names an address for the answer that is not registered for this application.")
			return "", false
		}
		acs = req.ACSURL
	}
	return acs, true
}

func parseCertificates(b64 []string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for _, s := range b64 {
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

func nameIDFormatOf(c directory.SAMLClient) string {
	if c.NameIDFormat == directory.NameIDEmail {
		return saml.FormatEmail
	}
	return saml.FormatPersistent
}

func (e *Endpoint) stepUp(ctx context.Context, tenant string, user pgtype.UUID) (bool, error) {
	unfamiliar, err := e.Watch.StepUp(ctx, tenant, user)
	if err != nil || !unfamiliar {
		return false, err
	}
	step, err := e.Second.Needs(ctx, tenant, user)
	return step == login.StepVerify, err
}

// signIn keeps the request and sends the browser to the sign-in page.
func (e *Endpoint) signIn(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, c directory.SAMLClient, in request) {
	if _, err := e.Limiter.Allow(r.Context(), ratelimit.LoginRequest, tenant, ratelimit.Subjects{Source: e.ClientIP.Addr(r)}); err != nil {
		var limited *ratelimit.LimitedError
		if errors.As(err, &limited) {
			w.Header().Set("Retry-After", fmt.Sprint(limited.Seconds()))
			page.Error(w, http.StatusTooManyRequests, genericDeniedTitle, "Too many sign-in requests. Wait a while and try again.")
			return
		}
		e.serverError(w, r, tenant, c.ID, "cannot count the sign-in request", err)
		return
	}
	data := url.Values{stateMarker: {"1"}, "id": {in.id}, "acs": {in.acs}}
	if in.relay != "" {
		data.Set("relay", in.relay)
	}
	if in.forceAuthn {
		data.Set(login.ReauthParam, "1")
	}
	id, err := e.Logins.Create(r.Context(), tenant, login.Request{ClientID: c.ID, Data: []byte(data.Encode())})
	if err != nil {
		e.serverError(w, r, tenant, c.ID, "cannot store the sign-in request", err)
		return
	}
	page.Headers(w)
	w.Header().Set("Location", issuerURL+login.Path+"?"+url.Values{"request": {id}}.Encode())
	w.WriteHeader(http.StatusFound)
}

// Continue goes on with a request after the sign-in page has signed the user in.
// The request waited in the store, so it is checked again against the
// application as it is now: an address that was taken away in the meantime is
// not posted to.
func (e *Endpoint) Continue(w http.ResponseWriter, r *http.Request, c login.Completed) {
	in, sp, ok := e.resume(w, r, c.Tenant, c.Request)
	if !ok {
		return
	}
	e.issue(w, r, c.Tenant, c.IssuerURL, sp, in, c.Session)
}

// Deny answers a request that waited for a sign-in that did not work (for
// example the provider refused). The application is told that the request was
// not served, with no reason that it could not know.
func (e *Endpoint) Deny(w http.ResponseWriter, r *http.Request, tenant string, stored login.Request, _, _ string) {
	in, sp, ok := e.resume(w, r, tenant, stored)
	if !ok {
		return
	}
	e.statusPost(w, r, tenant, e.PublicURL+"/t/"+url.PathEscape(tenant), sp, in, saml.StatusAuthnFailed)
}

func (e *Endpoint) resume(w http.ResponseWriter, r *http.Request, tenant string, stored login.Request) (request, directory.SAMLClient, bool) {
	v, err := url.ParseQuery(string(stored.Data))
	if err != nil {
		page.Error(w, http.StatusBadRequest, genericDeniedTitle, "This sign-in request is not valid. Go back to the application and start again.")
		return request{}, directory.SAMLClient{}, false
	}
	sp, err := directory.GetSAMLClient(r.Context(), e.Service.Pool, tenant, stored.ClientID)
	if err != nil || sp.Disabled || !slices.Contains(sp.ACSURLs, v.Get("acs")) {
		e.failure(w, r, tenant, "", reasonUnknownSP, http.StatusBadRequest, "The application cannot sign users in any more. Go back to the application and start again.")
		return request{}, directory.SAMLClient{}, false
	}
	return request{id: v.Get("id"), relay: v.Get("relay"), acs: v.Get("acs"), forceAuthn: v.Get(login.ReauthParam) == "1"}, sp, true
}

// issue checks that the user may use the application and posts the response.
func (e *Endpoint) issue(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, c directory.SAMLClient, in request, session sso.Session) {
	ctx := r.Context()
	user, err := directory.GetUser(ctx, e.Service.Pool, tenant, session.UserID)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		e.serverError(w, r, tenant, c.ID, "cannot read the user", err)
		return
	}
	access, err := directory.UserAccess(ctx, e.Service.Pool, tenant, session.UserID)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		e.serverError(w, r, tenant, c.ID, "cannot read the roles", err)
		return
	}
	// Checked at every request, not only at registration: an account that is
	// suspended, or that lost the role, gets no assertion from now on.
	if user.State != "active" || (len(c.RequiredRoles) > 0 && !slices.ContainsFunc(c.RequiredRoles, func(r string) bool { return slices.Contains(access.Roles, r) })) {
		e.userFailure(w, r, tenant, c.ID, session.UserID, reasonNotAllowed, "Your account may not use this application.")
		return
	}
	nameID, status, reason, msg := e.nameID(ctx, tenant, c, user)
	if status != 0 {
		e.userFailure(w, r, tenant, c.ID, session.UserID, reason, msg)
		return
	}
	attrs := attributes(c, user, access.Roles)
	signer, cert, err := e.Service.Keys.Signer(ctx, tenant)
	if errors.Is(err, ErrCertExpired) {
		e.Logger.Error("the SAML signing certificate has ended; applications of the tenant cannot sign in", "tenant", logsafe.Clean(tenant))
		e.failure(w, r, tenant, c.ID, reasonCertificate, http.StatusServiceUnavailable, "This application cannot be signed in to right now. Ask an administrator.")
		return
	}
	if err != nil {
		e.serverError(w, r, tenant, c.ID, "cannot get the signing key", err)
		return
	}
	now := e.now()
	_, doc, err := saml.BuildResponse(saml.IssuedAssertion{
		Issuer: EntityID(issuerURL), Audience: c.EntityID, ACS: in.acs, InResponseTo: in.id,
		NameID: nameID, NameIDFormat: nameIDFormatOf(c), Attributes: attrs,
		Now: now, AuthnInstant: session.AuthTime, SessionNotOnOrAfter: now.Add(time.Duration(c.SessionSeconds) * time.Second),
		SessionIndex: sessionIndex(session, c.ID), Sign: c.Sign, Key: signer, Certificate: cert.Raw,
		CertNotBefore: cert.NotBefore, CertNotAfter: cert.NotAfter,
	})
	switch {
	case errors.Is(err, saml.ErrBadValue):
		e.userFailure(w, r, tenant, c.ID, session.UserID, reasonBadValue, "Your account has a value that cannot be sent to this application. Ask an administrator.")
		return
	case err != nil:
		e.serverError(w, r, tenant, c.ID, "cannot build the response", err)
		return
	}
	e.Audit.Record(ctx, audit.Event{
		Tenant: tenant, Action: "saml.sso", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: directory.UUIDString(session.UserID), Realm: tenant},
		Target:  audit.Target{Type: "client", ID: c.ID},
		Details: map[string]any{"sp": c.ID, "force_authn": in.forceAuthn},
	})
	e.post(w, r, tenant, c.ID, in, saml.EncodeResponse(doc))
}

// post sends the browser to the application with the response.
func (e *Endpoint) post(w http.ResponseWriter, r *http.Request, tenant, client string, in request, response string) {
	if !postPage.RenderAutoPost(w, http.StatusOK, "Signing you in", postData{Action: in.acs, Response: response, RelayState: in.relay}, in.acs) {
		e.serverError(w, r, tenant, client, "the address of the response is not usable", errors.New("no host"))
	}
}

// statusPost answers a request with a response that has a status and no
// assertion.
func (e *Endpoint) statusPost(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, c directory.SAMLClient, in request, status string) {
	doc, err := saml.BuildStatusResponse(e.now(), in.acs, in.id, EntityID(issuerURL), status, "")
	if err != nil {
		e.serverError(w, r, tenant, c.ID, "cannot build the response", err)
		return
	}
	e.Audit.RecordAnonymousFailure(r.Context(), e.ClientIP.Addr(r), audit.Event{
		Tenant: tenant, Action: "saml.sso_failed", Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.Anonymous, Realm: tenant},
		Target:  audit.Target{Type: "client", ID: c.ID},
		Details: map[string]any{"reason": reasonStatus, "status": statusClass(status), "sp": c.ID},
	})
	e.post(w, r, tenant, c.ID, in, saml.EncodeResponse(doc))
}

func statusClass(s string) string { return s[strings.LastIndex(s, ":")+1:] }

// nameID returns the subject of the assertion. A non-zero status means that the
// user cannot get one, with the reason for the audit event and the text for the
// page.
func (e *Endpoint) nameID(ctx context.Context, tenant string, c directory.SAMLClient, user directory.User) (id string, status int, reason, msg string) {
	if c.NameIDFormat != directory.NameIDEmail {
		return directory.UUIDString(user.ID), 0, "", ""
	}
	if !user.EmailVerified || user.Email == "" {
		return "", http.StatusForbidden, reasonEmail, "Your email address is not verified, which this application needs. Verify it and try again."
	}
	got, err := directory.SAMLNameID(ctx, e.Service.Pool, tenant, c.ID, user.ID, user.Email)
	switch {
	case errors.Is(err, directory.ErrNameIDTaken):
		return "", http.StatusForbidden, reasonNameIDTaken, "Your email address was used by another account at this application. Ask an administrator."
	case err != nil:
		e.Logger.Error("cannot record the name identifier", "tenant", logsafe.Clean(tenant), "error", err.Error())
		return "", http.StatusInternalServerError, reasonServerError, "Something went wrong. Try again in a moment."
	}
	return got, 0, "", ""
}

// attributes returns what the mapping of the application releases. A source
// the user has no value for gives no attribute, never an empty one.
func attributes(c directory.SAMLClient, u directory.User, roles []string) []saml.ReleasedAttribute {
	var out []saml.ReleasedAttribute
	for _, m := range c.Attributes {
		var values []string
		switch {
		case m.Source == directory.AttrEmail:
			values = []string{u.Email}
		case m.Source == directory.AttrEmailVerified:
			values = []string{fmt.Sprint(u.EmailVerified)}
		case m.Source == directory.AttrName:
			values = []string{u.Name}
		case m.Source == directory.AttrUsername:
			values = []string{u.Username}
		case m.Source == directory.AttrRoles:
			values = roles
		case strings.HasPrefix(m.Source, "metadata."):
			values = metadataValue(u.Metadata[strings.TrimPrefix(m.Source, "metadata.")])
		}
		var kept []string
		for _, v := range values {
			if v != "" {
				kept = append(kept, cut(v, saml.MaxAttributeValue))
			}
		}
		if len(kept) > 0 {
			out = append(out, saml.ReleasedAttribute{Name: m.Name, FriendlyName: m.FriendlyName, URIFormat: m.Format == "uri", Values: kept})
		}
	}
	return out
}

// metadataValue turns a value of the profile into text. Only text, numbers and
// booleans are released; a list or an object is not.
func metadataValue(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case bool, float64, int, int64:
		return []string{fmt.Sprint(t)}
	}
	return nil
}

// cut shortens s to at most n bytes, at a character boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// sessionIndex names the session of the user at the application without
// telling the id of the session: a hash of both.
func sessionIndex(s sso.Session, client string) string {
	sum := sha256.Sum256(append(s.ID.Bytes[:], client...))
	return "_" + hex.EncodeToString(sum[:16])
}

// failure shows a page and records the failure. client is the application, if
// it is known.
func (e *Endpoint) failure(w http.ResponseWriter, r *http.Request, tenant, client, reason string, status int, msg string) {
	details := map[string]any{"reason": reason}
	target := audit.Target{}
	if client != "" {
		target = audit.Target{Type: "client", ID: client}
		details["sp"] = client
	}
	e.Audit.RecordAnonymousFailure(r.Context(), e.ClientIP.Addr(r), audit.Event{
		Tenant: tenant, Action: "saml.sso_failed", Outcome: audit.Failure,
		Actor: audit.Actor{Type: audit.Anonymous, Realm: tenant}, Target: target, Details: details,
	})
	page.Error(w, status, genericDeniedTitle, msg)
}

// userFailure is failure for a user who is signed in.
func (e *Endpoint) userFailure(w http.ResponseWriter, r *http.Request, tenant, client string, user pgtype.UUID, reason, msg string) {
	status := http.StatusForbidden
	if reason == reasonServerError {
		status = http.StatusInternalServerError
	}
	e.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "saml.sso_failed", Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.User, ID: directory.UUIDString(user), Realm: tenant},
		Target:  audit.Target{Type: "client", ID: client},
		Details: map[string]any{"reason": reason, "sp": client},
	})
	page.Error(w, status, genericDeniedTitle, msg)
}

func (e *Endpoint) serverError(w http.ResponseWriter, r *http.Request, tenant, client, what string, err error) {
	e.Logger.Error("SAML single sign-on: "+what, "tenant", logsafe.Clean(tenant), "client", logsafe.Clean(client), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, "Something went wrong", "Try again in a moment.")
}
