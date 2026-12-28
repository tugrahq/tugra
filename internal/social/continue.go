package social

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/sso"
)

// Continue serves GET <issuer>/login/social/continue?ticket=<t>, the last step
// before the session. The browser comes here by a redirect, a same-site
// navigation, so the binding cookie of the start comes with it, also after the
// cross-site POST of Apple. A ticket that the cookie does not match is not used
// up and signs nobody in: that is what stops somebody from signing a victim in
// to the account of the attacker by making the victim's browser load a callback.
func (e *Endpoint) Continue(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	if !e.allow(w, r, tenant, ratelimit.SocialContinue) {
		e.count("", reasonRate)
		return
	}
	ticket := r.URL.Query().Get("ticket")
	pending, err := e.o.Tokens.Peek(r.Context(), tenant, PurposeTicket, ticket)
	var data ticketData
	if err == nil {
		err = json.Unmarshal(pending.Data, &data)
	}
	if errors.Is(err, onetime.ErrInvalid) {
		e.count("", reasonBinding)
		unusable(w)
		return
	}
	if err != nil {
		e.serverError(w, "cannot read the ticket of a sign-in", tenant, err)
		return
	}
	cookie, err := r.Cookie(e.o.SSO.Cookies().BindingName(data.Cookie))
	if err != nil || !sameHash(hashOf(cookie.Value), data.Binding) {
		e.countFlow(flow{provider: data.Provider, saml: data.SAML}, reasonBinding)
		e.audit(r, flow{tenant: tenant, provider: data.Provider}, "", reasonBinding)
		unusable(w)
		return
	}
	// The ticket is used up only now, by the browser that started the flow.
	if _, err := e.o.Tokens.Consume(r.Context(), tenant, PurposeTicket, ticket); errors.Is(err, onetime.ErrInvalid) {
		e.countFlow(flow{provider: data.Provider, saml: data.SAML}, reasonBinding)
		unusable(w)
		return
	} else if err != nil {
		e.serverError(w, "cannot use the ticket of a sign-in", tenant, err)
		return
	}
	http.SetCookie(w, e.o.SSO.Cookies().Binding(tenant, data.Cookie, "", 0))
	if data.Link != nil {
		e.finishLink(w, r, tenant, issuerURL, pending.Subject, data)
		return
	}
	var inside secrets
	if err := e.open(tenant, "social_ticket", data.Sealed, &inside); err != nil {
		e.serverError(w, "cannot read the ticket of a sign-in", tenant, err)
		return
	}
	f := flow{tenant: tenant, issuerURL: issuerURL, provider: data.Provider, origin: data.Origin, request: inside.Request, cookie: data.Cookie, saml: data.SAML}
	var userID pgtype.UUID
	if err := userID.Scan(pending.Subject); err != nil {
		e.serverError(w, "cannot read the ticket of a sign-in", tenant, err)
		return
	}
	user, err := directory.GetUser(r.Context(), e.o.Pool, tenant, userID)
	if errors.Is(err, directory.ErrNotFound) || (err == nil && user.State != "active") {
		e.end(w, r, f, notUsable)
		return
	}
	if err != nil {
		e.serverError(w, "cannot read the user of a sign-in", tenant, err)
		return
	}
	step, err := e.o.Second.Needs(r.Context(), tenant, user.ID)
	if err != nil {
		e.serverError(w, "cannot read the second factor", tenant, err)
		return
	}
	if step == login.StepNone {
		var authTime time.Time
		if data.AuthTime != 0 {
			authTime = time.Unix(data.AuthTime, 0)
		}
		e.finish(w, r, f, user, session.Federated, authTime)
		return
	}
	req, err := e.o.Logins.Get(r.Context(), tenant, f.request)
	if errors.Is(err, login.ErrNotFound) {
		unusable(w)
		return
	}
	if err != nil {
		e.serverError(w, "cannot read the sign-in request", tenant, err)
		return
	}
	payload, err := e.seal(tenant, "social_payload", passage{Provider: f.provider, Origin: f.origin, Sealed: data.Sealed, SAML: f.saml})
	if err != nil {
		e.serverError(w, "cannot store the second step", tenant, err)
		return
	}
	if data.Proved {
		// The provider vouched for the address, as accepting an invitation does.
		e.o.Second.BeginProved(w, r, tenant, issuerURL, user, step, login.SourceSocial, req.ClientID, payload)
		return
	}
	e.o.Second.Begin(w, r, tenant, issuerURL, user, step, login.SourceSocial, req.ClientID, payload)
}

// passed goes on with a sign-in whose second factor worked.
func (e *Endpoint) passed(w http.ResponseWriter, r *http.Request, p login.Passed) {
	var pass passage
	var inside secrets
	err := e.open(p.Tenant, "social_payload", p.Payload, &pass)
	if err == nil {
		err = e.open(p.Tenant, "social_ticket", pass.Sealed, &inside)
	}
	if err != nil {
		e.serverError(w, "cannot read the second step", p.Tenant, err)
		return
	}
	user, err := directory.GetUser(r.Context(), e.o.Pool, p.Tenant, p.User)
	if errors.Is(err, directory.ErrNotFound) || (err == nil && user.State != "active") {
		unusable(w)
		return
	}
	if err != nil {
		e.serverError(w, "cannot read the user", p.Tenant, err)
		return
	}
	user.SessionEpoch = p.Epoch // as the first factor read the user
	e.finish(w, r, flow{tenant: p.Tenant, issuerURL: p.IssuerURL, provider: pass.Provider, origin: pass.Origin, request: inside.Request, saml: pass.SAML}, user, p.AMR(session.FederatedAndTOTP), time.Time{})
}

// refused counts and audits a second factor that did not work: a wrong code, or
// too many tries. The person is known by now, so the event names the user.
func (e *Endpoint) refused(r *http.Request, p login.Passed) {
	var pass passage
	if err := e.open(p.Tenant, "social_payload", p.Payload, &pass); err != nil {
		e.o.Logger.Error("cannot read the second step", "tenant", logsafe.Clean(p.Tenant), "error", err.Error())
		return
	}
	e.countFlow(flow{provider: pass.Provider, saml: pass.SAML}, reasonMFA)
	subject := directory.UUIDString(p.User)
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: p.Tenant, Action: "user.sign_in", Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.User, ID: subject, Realm: p.Tenant},
		Target:  audit.Target{Type: "user", ID: subject},
		Details: map[string]any{"client": p.Client, "via": "social", "idp": pass.Provider, "reason": reasonMFA},
	})
}

// finish starts the single sign-on session of a user who has proved all that is
// needed and goes on with the authorization request. authTime is when the
// provider says the person signed in, for a request that asked for a fresh
// sign-in; zero means now, also after a second factor, which was proved now.
func (e *Endpoint) finish(w http.ResponseWriter, r *http.Request, f flow, user directory.User, amr []string, authTime time.Time) {
	ctx := r.Context()
	// The session that the browser had is replaced, not kept beside the new one.
	before, err := e.o.SSO.FromRequest(ctx, r, f.tenant)
	if err != nil && !errors.Is(err, sso.ErrNoSession) {
		e.o.Logger.Error("cannot read the single sign-on session", "tenant", logsafe.Clean(f.tenant), "error", err.Error())
	}
	established, err := e.o.SSO.EstablishFor(ctx, w, f.tenant, user.ID, sso.SignIn{AuthTime: authTime, AMR: amr, IDP: f.provider, Epoch: user.SessionEpoch})
	if errors.Is(err, directory.ErrNotFound) { // suspended in the meantime
		e.end(w, r, f, notUsable)
		return
	}
	if err != nil {
		e.serverError(w, "cannot start the single sign-on session", f.tenant, err)
		return
	}
	req, err := e.o.Logins.Take(ctx, f.tenant, f.request)
	if errors.Is(err, login.ErrNotFound) { // used by a flow that ran twice
		_ = e.o.SSO.End(ctx, f.tenant, established.ID)
		unusable(w)
		return
	}
	if err != nil {
		e.serverError(w, "cannot take the sign-in request", f.tenant, err)
		return
	}
	e.o.Audit.Record(ctx, audit.Event{
		Tenant: f.tenant, Action: "user.sign_in", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: user.Subject(), Realm: f.tenant},
		Target:  audit.Target{Type: "user", ID: user.Subject()},
		Details: map[string]any{"client": req.ClientID, "via": "social", "idp": f.provider, "amr": amr},
	})
	if before.ID.Valid {
		if err := e.o.SSO.Replace(ctx, f.tenant, before.ID, established.ID); err != nil {
			e.o.Logger.Error("cannot end the earlier single sign-on session", "tenant", logsafe.Clean(f.tenant), "error", err.Error())
		}
	}
	e.countFlow(f, "success")
	e.o.Continue(w, r, login.Completed{Tenant: f.tenant, IssuerURL: f.issuerURL, Request: req, User: user, Session: established})
}
