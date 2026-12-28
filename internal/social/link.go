package social

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sso"
)

// The flow that links an identity to a user who is signed in uses the same
// three steps as a sign-in, with a state in link mode:
//
//  1. StartLink, called by the account page after it checked the person again.
//     The state holds the user and the single sign-on session.
//  2. The callback exchanges the code and keeps what the provider said in a
//     ticket. It links nothing: Apple answers with a cross-site POST, which
//     carries no cookie of the session.
//  3. Continue, a same-site redirect, checks the binding cookie and that the
//     browser still has the session that started the flow, and only then links.
//
// A flow in link mode never signs anybody in and never starts a session.

// The results that the flow reports to the account page, as the query "link" of
// the redirect. The page has a fixed text for each.
const (
	LinkDone    = "linked"
	linkAlready = "already"
	linkTaken   = "taken"
	linkSession = "session"
	linkFailed  = "failed"
)

// linkRef says whose flow it is: the user and the single sign-on session.
type linkRef struct {
	User    string `json:"user"`
	Session string `json:"session"`
}

// linkClaims is what the provider said, sealed in the ticket.
type linkClaims struct {
	Subject       string `json:"subject"`
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
	PrivateEmail  bool   `json:"private_email,omitempty"`
	// Issuer is the issuer of a generic provider at the time of the exchange.
	Issuer string `json:"issuer,omitempty"`
}

// Offered returns the providers that the tenant offers and that this server can
// reach: the ones a signed-in user may link.
func (e *Endpoint) Offered(ctx context.Context, tenant string) ([]login.Button, error) {
	buttons, err := e.o.Store.Buttons(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make([]login.Button, 0, len(buttons))
	for _, b := range buttons {
		if b.SAML || e.canBuild(b.Key) {
			out = append(out, login.Button{Key: b.Key, Label: b.Label})
		}
	}
	return out, nil
}

// StartLink sends the browser of a signed-in user to the provider, to link the
// account there to the user. The caller has checked the session and made the
// person prove who they are again. The provider is asked to make the person
// sign in again too, where it can, so that the account of a browser that stayed
// signed in at the provider is not linked without the person seeing it.
func (e *Endpoint) StartLink(w http.ResponseWriter, r *http.Request, tenant, issuerURL, provider string, user directory.User, session pgtype.UUID) {
	if !e.allow(w, r, tenant, ratelimit.SocialStart) {
		return
	}
	cfg, ok := e.lookup(w, r, tenant, provider)
	if !ok {
		return
	}
	link := &linkRef{User: user.Subject(), Session: directory.UUIDString(session)}
	if cfg.SAML != nil {
		e.startSAML(w, r, flow{tenant: tenant, issuerURL: issuerURL, provider: provider, origin: OriginLink, link: link, saml: true}, cfg, true, 0)
		return
	}
	prov, fail := e.build(r, provider, cfg)
	if fail != nil {
		e.endLink(w, r, flow{tenant: tenant, issuerURL: issuerURL, provider: provider, origin: OriginLink, link: link}, fail.Reason, linkFailed)
		return
	}
	verifier, nonce := random(32), random(16)
	cookie, cookieID := random(32), "social-"+hex.EncodeToString([]byte(random(6)))
	sealed, err := e.seal(tenant, "social_state", secrets{Verifier: verifier})
	var state string
	if err == nil {
		var data []byte
		data, err = json.Marshal(stateData{
			Provider: provider, Origin: OriginLink, Nonce: nonce, Sealed: sealed, Cookie: cookieID, Binding: hashOf(cookie),
			Link: link,
		})
		if err == nil {
			state, err = e.o.Tokens.Issue(r.Context(), onetime.Params{Tenant: tenant, Purpose: PurposeState, Subject: provider, TTL: stateTTL, Data: data})
		}
	}
	if err != nil {
		e.serverError(w, "cannot store the state of a link", tenant, err)
		return
	}
	challenge := sha256.Sum256([]byte(verifier))
	to := prov.AuthURL(idp.AuthParams{
		ClientID: cfg.ClientID, RedirectURI: redirectURI(issuerURL, provider), State: state, Nonce: nonce,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(challenge[:]), Reauth: true, MicrosoftTenant: cfg.MicrosoftTenant,
	})
	http.SetCookie(w, e.o.SSO.Cookies().Binding(tenant, cookieID, cookie, stateTTL))
	page.Headers(w)
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
}

// linkTicket ends the callback of a flow in link mode: it keeps what the
// provider said in a ticket for the browser that started the flow.
func (e *Endpoint) linkTicket(w http.ResponseWriter, r *http.Request, f flow, data stateData, claims idp.Claims, issuer string) {
	sealed, err := e.seal(f.tenant, "social_link", linkClaims{
		Subject: claims.Subject, Email: claims.Email, EmailVerified: claims.EmailVerified, PrivateEmail: claims.PrivateEmail, Issuer: issuer,
	})
	var ticket string
	if err == nil {
		var td []byte
		td, err = json.Marshal(ticketData{Provider: f.provider, Origin: OriginLink, Cookie: data.Cookie, Binding: data.Binding, Link: data.Link, Claims: sealed, SAML: f.saml})
		if err == nil {
			ticket, err = e.o.Tokens.Issue(r.Context(), onetime.Params{
				Tenant: f.tenant, Purpose: PurposeTicket, Subject: data.Link.User, TTL: ticketTTL, Data: td,
			})
		}
	}
	if err != nil {
		e.o.Logger.Error("cannot issue the ticket of a link", "tenant", logsafe.Clean(f.tenant), "error", err.Error())
		e.endLink(w, r, f, reasonOther, linkFailed)
		return
	}
	w.Header().Set("Location", f.issuerURL+ContinuePath+"?"+url.Values{"ticket": {ticket}}.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

// finishLink is the last step of a flow in link mode. The binding cookie was
// checked and the ticket used up.
func (e *Endpoint) finishLink(w http.ResponseWriter, r *http.Request, tenant, issuerURL, subject string, data ticketData) {
	f := flow{tenant: tenant, issuerURL: issuerURL, provider: data.Provider, origin: OriginLink, cookie: data.Cookie, link: data.Link, saml: data.SAML}
	var user pgtype.UUID
	var claims linkClaims
	err := user.Scan(subject)
	if err == nil && subject != data.Link.User {
		err = errors.New("the ticket names another user than its state")
	}
	if err == nil {
		err = e.open(tenant, "social_link", data.Claims, &claims)
	}
	if err != nil {
		e.o.Logger.Error("cannot read the ticket of a link", "tenant", logsafe.Clean(tenant), "error", err.Error())
		e.endLink(w, r, f, reasonOther, linkFailed)
		return
	}
	// The browser must still have the session that started the flow, and it must
	// be the session of the same user. The cookie of the session is not part of
	// the callback, so this is the first place that can check it.
	s, err := e.o.SSO.FromRequest(r.Context(), r, tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		e.o.Logger.Error("cannot read the single sign-on session", "tenant", logsafe.Clean(tenant), "error", err.Error())
		e.endLink(w, r, f, reasonOther, linkFailed)
		return
	}
	if err != nil || s.UserID != user || directory.UUIDString(s.ID) != data.Link.Session {
		e.endLink(w, r, f, "session_changed", linkSession)
		return
	}
	linked, err := directory.LinkIdentity(r.Context(), e.o.Pool, tenant, user, directory.SocialClaims{
		Provider: data.Provider, Subject: claims.Subject, Email: claims.Email, EmailVerified: claims.EmailVerified, PrivateEmail: claims.PrivateEmail, Issuer: claims.Issuer,
	})
	switch {
	case err == nil:
	case errors.Is(err, directory.ErrIdentityLinked):
		e.endLink(w, r, f, "already_linked", linkAlready)
		return
	case errors.Is(err, directory.ErrIdentityTaken):
		e.endLink(w, r, f, "identity_taken", linkTaken)
		return
	case errors.Is(err, directory.ErrSocialUserNotUsable), errors.Is(err, directory.ErrNotFound):
		e.endLink(w, r, f, reasonNotUsable, linkFailed)
		return
	default:
		e.o.Logger.Error("cannot link an identity", "tenant", logsafe.Clean(tenant), "error", err.Error())
		e.endLink(w, r, f, reasonOther, linkFailed)
		return
	}
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "identity.link", Outcome: audit.Success,
		Actor: audit.Actor{Type: audit.User, ID: subject, Realm: tenant}, Target: audit.Target{Type: "user", ID: subject},
		Details: map[string]any{"idp": data.Provider, "how": "self", "self": true, "identity": directory.UUIDString(linked.ID), "private_email": claims.PrivateEmail},
	})
	e.backToAccount(w, f, LinkDone)
}

// endLink finishes a flow in link mode that did not work: it records why and
// goes back to the account page, which says it in a fixed text.
func (e *Endpoint) endLink(w http.ResponseWriter, r *http.Request, f flow, reason, result string) {
	if f.cookie != "" {
		http.SetCookie(w, e.o.SSO.Cookies().Binding(f.tenant, f.cookie, "", 0))
	}
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: f.tenant, Action: "identity.link", Outcome: audit.Failure,
		Actor: audit.Actor{Type: audit.User, ID: f.link.User, Realm: f.tenant}, Target: audit.Target{Type: "user", ID: f.link.User},
		Details: map[string]any{"idp": f.provider, "self": true, "reason": reason},
	})
	e.backToAccount(w, f, result)
}

func (e *Endpoint) backToAccount(w http.ResponseWriter, f flow, result string) {
	page.Headers(w)
	w.Header().Set("Location", f.issuerURL+login.HomePath+"?"+url.Values{"link": {result}}.Encode())
	w.WriteHeader(http.StatusSeeOther)
}
