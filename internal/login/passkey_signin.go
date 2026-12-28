package login

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strconv"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/session"
)

// passkeyGetPage asks the browser for a passkey. The script of the page runs the
// ceremony and sends the answer in the form. The options are JSON that the
// server made, with the characters that could end the script escaped.
var passkeyGetPage = page.MustParse(`{{define "content"}}<h1>{{t .Heading}}</h1>
<p>{{t "passkey.browser_ask_use"}}</p>
<p class="alert" id="passkey-error" role="alert" hidden>{{t "passkey.failed_retry"}}{{if .Back}} <a href="{{.Back}}">{{t "common.go_back"}}</a>{{end}}</p>
<noscript><p class="alert" role="alert">{{t "passkey.needs_js"}}{{if .Back}} <a href="{{.Back}}">{{t "common.go_back"}}</a>{{end}}</p></noscript>
<script type="application/json" id="passkey-options">{{.Options}}</script>
<form method="post" action="{{.Action}}" id="passkey-form" data-mode="get">
{{range .Fields}}<input type="hidden" name="{{.Name}}" value="{{.Value}}">
{{end}}<input type="hidden" name="response" value="">
<button type="button" id="passkey-go">{{t "passkey.use"}}</button>
</form>{{end}}`)

type passkeyGetView struct {
	Action, Back string
	Heading      i18n.Msg
	Fields       []field
	Options      template.JS
}

var passkeyRefused = i18n.M("passkey.refused")

// allow counts a start or an answer of a passkey against the limit of the
// address. It answers and returns false if the limit is reached.
func allowPasskey(w http.ResponseWriter, r *http.Request, l *ratelimit.Limiter, ip *clientip.Resolver, purpose ratelimit.Purpose, tenant string) bool {
	if l == nil {
		return true
	}
	_, err := l.Allow(r.Context(), purpose, tenant, ratelimit.Subjects{Source: ip.Addr(r)})
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		return true
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		page.Error(w, http.StatusTooManyRequests, i18n.M("common.too_many_title"), i18n.M("common.wait"))
	default:
		page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_later"))
	}
	return false
}

// passkeyStart shows the page that asks for a passkey as the second step.
func (s *SecondFactor) passkeyStart(w http.ResponseWriter, r *http.Request, tenant, step string, data stepData, user pgtype.UUID) {
	if s.o.Passkeys == nil || data.Source == SourcePasskey {
		expired(w)
		return
	}
	if !allowPasskey(w, r, s.o.Limiter, s.o.ClientIP, ratelimit.PasskeyStart, tenant) {
		return
	}
	options, ceremony, err := s.o.Passkeys.BeginAssertion(r.Context(), tenant, user)
	switch {
	case errors.Is(err, passkey.ErrNoUser):
		expired(w)
		return
	case err != nil:
		s.serverError(w, "cannot start a passkey assertion", tenant, err)
		return
	}
	passkeyGetPage.RenderWithPasskeyScript(w, http.StatusOK, i18n.M("passkey.use_title"), passkeyGetView{
		Heading: i18n.M("passkey.use_title"), Action: "mfa", Back: "mfa?" + url.Values{"step": {step}}.Encode(),
		Fields:  []field{{"step", step}, {"csrf", s.csrf.Token(tenant, bound(step))}, {"action", "passkey"}, {"ceremony", ceremony}},
		Options: template.JS(options),
	})
}

// passkeyFinish checks the answer of a passkey as the second step. It returns
// the amr of the step, or answers and returns false.
func (s *SecondFactor) passkeyFinish(w http.ResponseWriter, r *http.Request, tenant, step string, data stepData, user pgtype.UUID, ceremony, response string) ([]string, bool) {
	if s.o.Passkeys == nil || data.Source == SourcePasskey {
		expired(w)
		return nil, false
	}
	if !allowPasskey(w, r, s.o.Limiter, s.o.ClientIP, ratelimit.PasskeyFinish, tenant) {
		return nil, false
	}
	got, err := s.o.Passkeys.FinishAssertion(r.Context(), tenant, user, ceremony, []byte(response))
	switch {
	case err == nil:
		s.record(r, tenant, "passkey.sign_in", audit.Success, data, user, "")
		return session.PasskeyAMR("", got.BackedUp, got.UserVerified), true
	case errors.Is(err, passkey.ErrCloned), errors.Is(err, passkey.ErrAssertion):
		reason := "invalid_assertion"
		if errors.Is(err, passkey.ErrCloned) {
			reason = "cloned"
			s.o.Logger.Warn("passkey counter went back; the passkey may be cloned", "tenant", tenant, "user", directory.UUIDString(user))
		}
		s.record(r, tenant, "passkey.sign_in", audit.Failure, data, user, reason)
		s.refusedBy(r, tenant, data, user)
		s.render(w, r, http.StatusUnauthorized, tenant, step, data, user, passkeyRefused)
	default:
		s.serverError(w, "cannot check a passkey", tenant, err)
	}
	return nil, false
}

// startPasskey shows the page that asks for a passkey, in place of a password.
func (p *Pages) startPasskey(w http.ResponseWriter, r *http.Request, tenant, id string) {
	if !allowPasskey(w, r, p.o.Limiter, p.o.ClientIP, ratelimit.PasskeyStart, tenant) {
		return
	}
	options, ceremony, err := p.o.Passkeys.BeginLogin(r.Context(), tenant)
	if err != nil {
		p.serverError(w, "cannot start a passkey sign-in", tenant, err)
		return
	}
	passkeyGetPage.RenderWithPasskeyScript(w, http.StatusOK, i18n.M("signin.passkey"), passkeyGetView{
		Heading: i18n.M("signin.passkey"), Action: "login", Back: "login?" + url.Values{"request": {id}}.Encode(),
		Fields:  []field{{"request", id}, {"csrf", p.csrf.Token(tenant, id)}, {"passkey_finish", "1"}, {"ceremony", ceremony}},
		Options: template.JS(options),
	})
}

// finishPasskey signs the user in with the answer of the authenticator. A
// passkey that checked the user is the whole sign-in. One that did not is the
// first step, and what the user or the policy needs follows it.
func (p *Pages) finishPasskey(w http.ResponseWriter, r *http.Request, tenant, issuerURL, id string, req Request, ceremony, response string) {
	if !allowPasskey(w, r, p.o.Limiter, p.o.ClientIP, ratelimit.PasskeyFinish, tenant) {
		return
	}
	got, err := p.o.Passkeys.FinishLogin(r.Context(), tenant, ceremony, []byte(response))
	switch {
	case errors.Is(err, passkey.ErrCloned), errors.Is(err, passkey.ErrAssertion):
		reason := "invalid_assertion"
		if errors.Is(err, passkey.ErrCloned) {
			reason = "cloned"
			p.o.Logger.Warn("passkey counter went back; the passkey may be cloned", "tenant", logsafe.Clean(tenant), "user", directory.UUIDString(got.User))
		}
		p.failedPasskey(r, tenant, req, got.User, reason)
		p.render(w, r, http.StatusUnauthorized, tenant, id, "", passkeyRefused)
		return
	case err != nil:
		p.serverError(w, "cannot check a passkey", tenant, err)
		return
	}
	account, err := directory.GetUser(r.Context(), p.o.Pool, tenant, got.User)
	if err != nil || account.State != "active" {
		p.failedPasskey(r, tenant, req, pgtype.UUID{}, "invalid_assertion")
		p.render(w, r, http.StatusUnauthorized, tenant, id, "", passkeyRefused)
		return
	}
	p.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "passkey.sign_in", Outcome: audit.Success,
		Actor:   audit.Actor{Type: audit.User, ID: account.Subject(), Realm: tenant},
		Target:  audit.Target{Type: "passkey", ID: directory.UUIDString(got.Passkey)},
		Details: map[string]any{"client": req.ClientID, "via": "browser", "user_verified": got.UserVerified},
	})
	ref, _ := parse(id) // the request was read, so the id is one
	amr := session.PasskeyAMR("", got.BackedUp, got.UserVerified)
	if !got.UserVerified && p.o.Second != nil {
		step, err := p.o.Second.NeedsAfterPasskey(r.Context(), tenant, account.ID)
		if err != nil {
			p.serverError(w, "cannot read the second factor", tenant, err)
			return
		}
		if step != StepNone {
			payload := append([]byte{amr[0][0]}, ref...) // 's' or 'h'
			p.o.Second.Begin(w, r, tenant, issuerURL, account, step, SourcePasskey, req.ClientID, payload)
			return
		}
	}
	p.complete(w, r, tenant, issuerURL, ref, req, account, amr, func(w http.ResponseWriter) {
		p.failedPasskey(r, tenant, req, pgtype.UUID{}, "invalid_assertion")
		p.render(w, r, http.StatusUnauthorized, tenant, id, "", passkeyRefused)
	})
}

// passedPasskey goes on with a passkey sign-in whose second factor worked. The
// payload is the kind of the passkey, s for a synced one, and the request.
func (p *Pages) passedPasskey(w http.ResponseWriter, r *http.Request, pass Passed) {
	if len(pass.Payload) < 2 {
		expired(w)
		return
	}
	first := "hwk"
	if pass.Payload[0] == 's' {
		first = "swk"
	}
	ref := pass.Payload[1:]
	account, err := directory.GetUser(r.Context(), p.o.Pool, pass.Tenant, pass.User)
	if errors.Is(err, directory.ErrNotFound) {
		expired(w)
		return
	}
	if err != nil {
		p.serverError(w, "cannot read the user", pass.Tenant, err)
		return
	}
	account.SessionEpoch = pass.Epoch // as the first factor read the user
	req, err := p.o.Store.getRef(r.Context(), pass.Tenant, ref)
	if errors.Is(err, ErrNotFound) {
		expired(w)
		return
	}
	if err != nil {
		p.serverError(w, "cannot read the sign-in request", pass.Tenant, err)
		return
	}
	p.complete(w, r, pass.Tenant, pass.IssuerURL, ref, req, account, []string{first, "otp", "mfa"}, expired)
}

// failedPasskey audits a passkey sign-in that did not work.
func (p *Pages) failedPasskey(r *http.Request, tenant string, req Request, user pgtype.UUID, reason string) {
	actor := audit.Actor{Type: audit.Anonymous, Realm: tenant}
	if user.Valid {
		actor = audit.Actor{Type: audit.User, ID: directory.UUIDString(user), Realm: tenant}
	}
	p.o.Audit.RecordAnonymousFailure(r.Context(), p.o.ClientIP.Addr(r), audit.Event{
		Tenant: tenant, Action: "passkey.sign_in", Outcome: audit.Failure, Actor: actor,
		Target:  audit.Target{Type: "client", ID: req.ClientID},
		Details: map[string]any{"reason": reason, "via": "browser"},
	})
}
