package maillink

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/signin"
)

const maxForm = 16 << 10

// PasswordTexts are the words of a PasswordPage.
type PasswordTexts struct {
	// Title is the heading of the form, Note the sentence below it and Button
	// its button.
	Title, Note, Button i18n.Msg
	// DoneTitle and Done are what is shown when the password is set.
	DoneTitle, Done i18n.Msg
	// Refused is the heading of the error pages, Invalid the text for a link
	// that does not work.
	Refused, Invalid i18n.Msg
}

// PasswordPage is the page of a link that lets its receiver choose a password:
// a password reset or an invitation. All fields are required.
type PasswordPage struct {
	Links  Links
	Tokens *onetime.Store
	// Purpose is the purpose of the one-time tokens of the links.
	Purpose string
	CSRF    page.CSRF
	// PublicURL is TUGRA_PUBLIC_URL, where forms must come from.
	PublicURL string
	// Set uses the token up and sets the password. It returns
	// directory.ErrInvalid for a password that the policy refuses and
	// onetime.ErrInvalid for a token that does not work.
	Set func(ctx context.Context, tenant, token, password string) error
	// SetUser is Set for a page that goes on with the user whose password was
	// set. If it is set, Set is not used.
	SetUser func(ctx context.Context, tenant, token, password string) (pgtype.UUID, error)
	// Then, if set, may answer instead of the done page, once the password is
	// set and SetUser returned the user. It returns true if it answered.
	Then   func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID) bool
	Texts  PasswordTexts
	Logger *slog.Logger
}

var (
	passwordForm = page.MustParse(`{{define "content"}}<h1>{{t .Title}}</h1>
{{if .Error}}<p class="alert" id="error" role="alert">{{t .Error}}</p>
{{end}}<p class="muted">{{t .Note}}</p>
<form method="post" action="{{.Action}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="password">{{t "account.new_password"}}</label>
<input id="password" name="password" type="password" autocomplete="new-password" minlength="8" required autofocus{{if .Error}} aria-describedby="error"{{end}}>
<button type="submit">{{t .Button}}</button>
</form>{{end}}`)

	passwordDone = page.MustParse(`{{define "content"}}<h1>{{t .DoneTitle}}</h1>
<p>{{t .Done}}</p>{{end}}`)
)

type passwordData struct {
	PasswordTexts
	// Action is the address of the page, relative to itself.
	Action, CSRF string
	Error        i18n.Msg
}

var lengthRule = i18n.M("maillink.length_rule")

// Show serves GET. A link moves its token out of the address first; the page
// itself uses nothing up.
func (p *PasswordPage) Show(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	if p.Links.Moved(w, r, tenant, issuerURL) {
		return
	}
	token := p.Links.Token(r, tenant)
	if !p.pending(w, r, tenant, token) {
		return
	}
	p.form(w, http.StatusOK, tenant, token, nil)
}

// Submit serves POST: it uses the token up and sets the password.
func (p *PasswordPage) Submit(w http.ResponseWriter, r *http.Request, tenant, issuerURL string) {
	token := p.Links.Token(r, tenant)
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if !page.SameOrigin(r, p.PublicURL) || !p.CSRF.Valid(tenant, token, r.PostFormValue("csrf")) {
		page.Error(w, http.StatusForbidden, p.Texts.Refused, i18n.M("maillink.form_invalid"))
		return
	}
	// Before the password is hashed, which is costly on purpose.
	if !p.pending(w, r, tenant, token) {
		return
	}
	password := r.PostFormValue("password")
	if !signin.ValidPassword(password) {
		p.form(w, http.StatusBadRequest, tenant, token, lengthRule)
		return
	}
	var user pgtype.UUID
	var err error
	if p.SetUser != nil {
		user, err = p.SetUser(r.Context(), tenant, token, password)
	} else {
		err = p.Set(r.Context(), tenant, token, password)
	}
	switch {
	case errors.Is(err, directory.ErrInvalid):
		p.form(w, http.StatusBadRequest, tenant, token, lengthRule)
	case errors.Is(err, onetime.ErrInvalid):
		p.invalid(w, tenant)
	case err != nil:
		p.serverError(w, tenant, err)
	default:
		p.Links.Forget(w, tenant)
		if p.Then != nil && p.Then(w, r, tenant, issuerURL, user) {
			return
		}
		passwordDone.Render(w, http.StatusOK, p.Texts.DoneTitle, p.Texts)
	}
}

// pending answers and returns false unless the token can still be used.
func (p *PasswordPage) pending(w http.ResponseWriter, r *http.Request, tenant, token string) bool {
	_, err := p.Tokens.Peek(r.Context(), tenant, p.Purpose, token)
	switch {
	case errors.Is(err, onetime.ErrInvalid):
		p.invalid(w, tenant)
	case err != nil:
		p.serverError(w, tenant, err)
	}
	return err == nil
}

func (p *PasswordPage) form(w http.ResponseWriter, status int, tenant, token string, message i18n.Msg) {
	passwordForm.Render(w, status, p.Texts.Title, passwordData{
		PasswordTexts: p.Texts, Action: p.Links.path[1:], CSRF: p.CSRF.Token(tenant, token), Error: message,
	})
}

func (p *PasswordPage) invalid(w http.ResponseWriter, tenant string) {
	p.Links.Forget(w, tenant)
	page.Error(w, http.StatusBadRequest, p.Texts.Refused, p.Texts.Invalid)
}

func (p *PasswordPage) serverError(w http.ResponseWriter, tenant string, err error) {
	p.Logger.Error("cannot set a password through a link", "tenant", logsafe.Clean(tenant), "purpose", p.Purpose, "error", err.Error())
	page.Error(w, http.StatusInternalServerError, i18n.M("common.wrong_title"), i18n.M("common.try_moment"))
}
