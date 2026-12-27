package phone

import (
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strconv"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sms"
	"github.com/tugrahq/tugra/internal/sso"
)

// Path is the page where a user who is signed in adds a phone number and proves
// it, below the issuer of a tenant. It has no sign-in of its own: the single
// sign-on session of the browser says who the user is.
const Path = "/account/phone"

// maxForm is the largest form that the page reads.
const maxForm = 4 << 10

// PageOptions are what the page needs. All of them are required.
type PageOptions struct {
	Pool     *pgxpool.Pool
	Service  *Service
	SSO      *sso.Service
	Audit    *audit.Recorder
	ClientIP *clientip.Resolver
	// PublicURL is TUGRA_PUBLIC_URL, where forms must come from.
	PublicURL string
	// CSRFKeys sign the tokens of the forms.
	CSRFKeys [][]byte
	Logger   *slog.Logger
}

// Page serves the page of the phone number of a user who is signed in.
type Page struct {
	o    PageOptions
	csrf page.CSRF
}

// NewPage returns the page.
func NewPage(o PageOptions) *Page { return &Page{o: o, csrf: page.NewCSRF(o.CSRFKeys...)} }

var phonePage = page.MustParse(`{{define "content"}}<h1>{{t "phone.title"}}</h1>
{{if .Message}}<p role="status" id="status">{{t .Message}}</p>
{{end}}{{if .Error}}<p class="alert" id="error" role="alert">{{t .Error}}</p>
{{end}}{{if .Number}}<p>{{if .Verified}}{{t "phone.verified_line" "number" .Number}}{{else}}{{t "phone.unverified_line" "number" .Number}}{{end}}</p>
{{if not .Verified}}<form method="post" action="phone">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="send">
<button type="submit" class="secondary">{{t "phone.send_code"}}</button>
</form>
<form method="post" action="phone">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="verify">
<label for="phone-code">{{t "common.code"}}</label>
<input id="phone-code" name="code" type="text" inputmode="numeric" autocomplete="one-time-code" autocapitalize="none" autocorrect="off" spellcheck="false" pattern="[0-9 \-]*" maxlength="12" required{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">{{t "phone.verify"}}</button>
</form>
{{end}}{{end}}<form method="post" action="phone">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="set">
<label for="phone">{{if .Number}}{{t "phone.new"}}{{else}}{{t "phone.title"}}{{end}}</label>
<input id="phone" name="phone" type="tel" autocomplete="tel" inputmode="tel" placeholder="+90 555 123 45 67" maxlength="32" required>
<button type="submit">{{if .Number}}{{t "phone.change"}}{{else}}{{t "phone.add"}}{{end}}</button>
</form>
{{if .Number}}<form method="post" action="phone">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="action" value="remove">
<button type="submit" class="secondary">{{t "phone.remove"}}</button>
</form>
{{end}}<p><a href="../account">{{t "account.back"}}</a></p>{{end}}`)

type phoneView struct {
	CSRF           string
	Message, Error i18n.Msg
	Number         string
	Verified       bool
}

func bondOf(s sso.Session) string { return "phone:" + directory.UUIDString(s.ID) }

// available answers with a not-found page if the installation cannot send a
// text message or the tenant switched the account pages off.
func (p *Page) available(w http.ResponseWriter, r *http.Request, tenant string) bool {
	on, err := directory.AccountPageEnabled(r.Context(), p.o.Pool, tenant)
	if err != nil {
		p.serverError(w, "cannot read the account page setting", tenant, err)
		return false
	}
	if !on || tenant == directory.SystemTenant || !p.o.Service.Offered(r.Context()) {
		page.Error(w, http.StatusNotFound, i18n.M("common.not_found"), i18n.M("phone.none"))
		return false
	}
	return true
}

func (p *Page) signedIn(w http.ResponseWriter, r *http.Request, tenant string) (sso.Session, directory.User, bool) {
	s, err := p.o.SSO.FromRequest(r.Context(), r, tenant)
	if errors.Is(err, sso.ErrNoSession) {
		page.Error(w, http.StatusUnauthorized, i18n.M("account.sign_in_first"), i18n.M("account.sign_in_first_detail"))
		return s, directory.User{}, false
	}
	var user directory.User
	if err == nil {
		user, err = directory.GetUser(r.Context(), p.o.Pool, tenant, s.UserID)
	}
	if err != nil {
		p.serverError(w, "cannot read the single sign-on session", tenant, err)
		return s, user, false
	}
	return s, user, true
}

// Show serves GET: the number of the user and what they can do with it.
func (p *Page) Show(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	if !p.available(w, r, tenant) {
		return
	}
	s, user, ok := p.signedIn(w, r, tenant)
	if !ok {
		return
	}
	p.view(w, r, http.StatusOK, tenant, s, user, nil, nil)
}

func (p *Page) view(w http.ResponseWriter, r *http.Request, status int, tenant string, s sso.Session, user directory.User, message, problem i18n.Msg) {
	v := phoneView{CSRF: p.csrf.Token(tenant, bondOf(s)), Message: message, Error: problem}
	n, err := p.o.Service.Get(r.Context(), tenant, user.ID)
	if err != nil && !errors.Is(err, ErrNoPhone) {
		p.serverError(w, "cannot read the phone number", tenant, err)
		return
	}
	v.Number, v.Verified = n.E164, n.Verified
	phonePage.Render(w, status, i18n.M("phone.title"), v)
}

// Submit serves POST: adding, changing and removing the number, asking for a
// code and typing it.
func (p *Page) Submit(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	if !p.available(w, r, tenant) {
		return
	}
	if !page.SameOrigin(r, p.o.PublicURL) {
		page.Error(w, http.StatusForbidden, i18n.M("phone.cannot_change"), i18n.M("common.cross_site_page"))
		return
	}
	values, ok := readForm(w, r)
	if !ok {
		return
	}
	s, user, ok := p.signedIn(w, r, tenant)
	if !ok {
		return
	}
	if !p.csrf.Valid(tenant, bondOf(s), values.Get("csrf")) {
		page.Error(w, http.StatusForbidden, i18n.M("phone.cannot_change"), i18n.M("common.form_expired_page"))
		return
	}
	switch values.Get("action") {
	case "set":
		p.set(w, r, tenant, s, user, values.Get("phone"))
	case "remove":
		p.remove(w, r, tenant, s, user)
	case "send":
		p.send(w, r, tenant, s, user)
	case "verify":
		p.verify(w, r, tenant, s, user, values.Get("code"))
	default:
		page.Error(w, http.StatusBadRequest, i18n.M("phone.cannot_change"), i18n.M("common.form_invalid"))
	}
}

func (p *Page) set(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, raw string) {
	switch _, err := p.o.Service.Set(r.Context(), tenant, user.ID, raw); {
	case errors.Is(err, directory.ErrInvalid):
		p.record(r, tenant, "user.phone_set", audit.Failure, user, "invalid_request")
		p.view(w, r, http.StatusBadRequest, tenant, s, user, nil, i18n.M("phone.format"))
	case err != nil:
		p.serverError(w, "cannot set the phone number", tenant, err)
	default:
		p.record(r, tenant, "user.phone_set", audit.Success, user, "")
		p.view(w, r, http.StatusOK, tenant, s, user, i18n.M("phone.saved"), nil)
	}
}

func (p *Page) remove(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User) {
	switch err := p.o.Service.Clear(r.Context(), tenant, user.ID); {
	case errors.Is(err, ErrNoPhone):
		p.view(w, r, http.StatusConflict, tenant, s, user, nil, i18n.M("phone.nothing_to_remove"))
	case err != nil:
		p.serverError(w, "cannot remove the phone number", tenant, err)
	default:
		p.record(r, tenant, "user.phone_remove", audit.Success, user, "")
		p.view(w, r, http.StatusOK, tenant, s, user, i18n.M("phone.removed"), nil)
	}
}

func (p *Page) send(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User) {
	var limited *ratelimit.LimitedError
	switch err := p.o.Service.Send(r.Context(), tenant, user.ID, p.o.ClientIP.Addr(r)); {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		p.record(r, tenant, "user.phone_verify_request", audit.Failure, user, "rate_limited")
		p.view(w, r, http.StatusTooManyRequests, tenant, s, user, nil, i18n.M("phone.too_many_codes"))
	case errors.Is(err, ErrNoPhone):
		p.view(w, r, http.StatusConflict, tenant, s, user, nil, i18n.M("phone.add_first"))
	case errors.Is(err, ErrAlreadyVerified):
		p.view(w, r, http.StatusConflict, tenant, s, user, nil, i18n.M("phone.already"))
	case errors.Is(err, sms.ErrNotConfigured), errors.Is(err, sms.ErrNoRecipient):
		p.view(w, r, http.StatusServiceUnavailable, tenant, s, user, nil, i18n.M("phone.cannot_send"))
	case err != nil:
		p.serverError(w, "cannot send a code", tenant, err)
	default:
		p.record(r, tenant, "user.phone_verify_request", audit.Success, user, "")
		// The same words whether or not a message was sent: a number that
		// another user holds gets none, and nobody learns that.
		p.view(w, r, http.StatusOK, tenant, s, user, i18n.M("phone.sent"), nil)
	}
}

func (p *Page) verify(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, code string) {
	var limited *ratelimit.LimitedError
	switch err := p.o.Service.Verify(r.Context(), tenant, user.ID, code); {
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		p.record(r, tenant, "user.phone_verify", audit.Failure, user, "rate_limited")
		p.view(w, r, http.StatusTooManyRequests, tenant, s, user, nil, i18n.M("common.throttled"))
	case errors.Is(err, ErrNoPhone):
		p.view(w, r, http.StatusConflict, tenant, s, user, nil, i18n.M("phone.add_first"))
	case errors.Is(err, ErrInvalidCode):
		p.record(r, tenant, "user.phone_verify", audit.Failure, user, "invalid_code")
		p.view(w, r, http.StatusUnauthorized, tenant, s, user, nil, i18n.M("mfa.code_expired"))
	case err != nil:
		p.serverError(w, "cannot verify the phone number", tenant, err)
	default:
		p.record(r, tenant, "user.phone_verify", audit.Success, user, "")
		p.view(w, r, http.StatusOK, tenant, s, user, i18n.M("phone.verified"), nil)
	}
}

// record writes an audit event. The number is never in it.
func (p *Page) record(r *http.Request, tenant, action, outcome string, user directory.User, reason string) {
	details := map[string]any{"via": "account"}
	if reason != "" {
		details["reason"] = reason
	}
	p.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: outcome,
		Actor: audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant}, Target: audit.Target{Type: "user", ID: user.Subject()},
		Details: details,
	})
}

func (p *Page) serverError(w http.ResponseWriter, message, tenant string, err error) {
	p.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
}

func readForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/x-www-form-urlencoded" {
		page.Error(w, http.StatusBadRequest, i18n.M("phone.cannot_change"), i18n.M("common.form_invalid"))
		return nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxForm))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			page.Error(w, http.StatusRequestEntityTooLarge, i18n.M("phone.cannot_change"), i18n.M("common.form_large"))
		} else {
			page.Error(w, http.StatusBadRequest, i18n.M("phone.cannot_change"), i18n.M("common.form_invalid"))
		}
		return nil, false
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		page.Error(w, http.StatusBadRequest, i18n.M("phone.cannot_change"), i18n.M("common.form_invalid"))
		return nil, false
	}
	return values, true
}
