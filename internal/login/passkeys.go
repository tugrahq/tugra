package login

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sso"
)

// passkeyPage runs the ceremony of a new passkey. The browser asks the user for
// the authenticator, and the script of the page sends the answer back in the
// form. The options are JSON that the server made, with the characters that
// could end the script escaped.
var passkeyPage = page.MustParse(`{{define "content"}}<h1>Add a passkey</h1>
<p>Your browser will ask you to use this device, a phone or a security key. Press the button to start.</p>
<p class="alert" id="passkey-error" role="alert" hidden>The passkey was not made. Nothing was saved. You can try again, or go back to <a href="account">your account</a>.</p>
<noscript><p class="alert" role="alert">Making a passkey needs JavaScript. <a href="account">Go back to your account.</a></p></noscript>
<script type="application/json" id="passkey-options">{{.Options}}</script>
<form method="post" action="account" id="passkey-form" data-mode="create">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="finish_passkey" value="1">
<input type="hidden" name="ceremony" value="{{.Ceremony}}">
<input type="hidden" name="passkey_name" value="{{.Name}}">
<input type="hidden" name="response" value="">
<button type="button" id="passkey-go">Make a passkey</button>
</form>
<p class="after"><a href="account">Cancel</a></p>{{end}}`)

type passkeyView struct {
	CSRF, Ceremony, Name string
	// Options is JSON, safe inside a script element that is not run.
	Options template.JS
}

// passkeys fills the part of the account page about passkeys.
func (a *Account) passkeys(ctx context.Context, tenant string, user pgtype.UUID, v *homeView) error {
	if a.o.Passkeys == nil {
		return nil
	}
	list, err := a.o.Passkeys.List(ctx, tenant, user)
	if err != nil {
		return err
	}
	v.ShowPasskeys, v.PasskeyRoom = true, len(list) < passkey.Max
	for _, p := range list {
		row := homePasskey{
			ID: directory.UUIDString(p.ID), Name: p.Name, Added: p.CreatedAt.UTC().Format(time.DateOnly),
			Synced: p.BackupEligible, Cloned: p.CloneWarning,
		}
		if !p.LastUsedAt.IsZero() {
			row.Used = p.LastUsedAt.UTC().Format(time.DateOnly)
		}
		v.Passkeys = append(v.Passkeys, row)
	}
	// CanChange and HasPassword are set by links, which the page always runs.
	return nil
}

func (a *Account) recordPasskey(r *http.Request, tenant, action, outcome string, user directory.User, target pgtype.UUID, reason string, extra map[string]any) {
	details := map[string]any{"user": user.Subject(), "self": true, "via": "account"}
	if reason != "" {
		details["reason"] = reason
	}
	for k, v := range extra {
		details[k] = v
	}
	t := audit.Target{Type: "user", ID: user.Subject()}
	if target.Valid {
		t = audit.Target{Type: "passkey", ID: directory.UUIDString(target)}
	}
	a.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: action, Outcome: outcome,
		Actor: audit.Actor{Type: audit.User, ID: user.Subject(), Realm: tenant}, Target: t, Details: details,
	})
}

// addPasskey starts the registration of a passkey. Like linking an account it
// needs the password again, or a recent sign-in for a user without one.
func (a *Account) addPasskey(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, name, secret string) {
	const action = "passkey.register"
	if a.o.Passkeys == nil {
		page.Error(w, http.StatusBadRequest, "Cannot change the account", "The form is not valid.")
		return
	}
	if !a.reauthenticate(w, r, tenant, action, "passkeys", s, user, secret) {
		return
	}
	options, ceremony, err := a.o.Passkeys.Begin(r.Context(), tenant, user.ID, signin.Account(user), displayName(user))
	switch {
	case errors.Is(err, passkey.ErrLimit):
		a.recordPasskey(r, tenant, action, audit.Failure, user, pgtype.UUID{}, "limit", nil)
		a.fail(w, r, http.StatusConflict, tenant, s, user, "You have the most passkeys that are allowed. Remove one to add another.")
		return
	case errors.Is(err, passkey.ErrNoUser):
		a.fail(w, r, http.StatusConflict, tenant, s, user, "A passkey cannot be added now.")
		return
	case err != nil:
		a.serverError(w, "cannot start the registration of a passkey", tenant, err)
		return
	}
	passkeyPage.RenderWithPasskeyScript(w, http.StatusOK, "Add a passkey", passkeyView{
		CSRF: a.csrf.Token(tenant, bondOf(s)), Ceremony: ceremony, Name: name, Options: template.JS(options),
	})
}

// finishPasskey keeps the passkey that the browser made.
func (a *Account) finishPasskey(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, ceremony, name, response string) {
	const action = "passkey.register"
	if a.o.Passkeys == nil {
		page.Error(w, http.StatusBadRequest, "Cannot change the account", "The form is not valid.")
		return
	}
	got, err := a.o.Passkeys.Finish(r.Context(), tenant, user.ID, ceremony, name, []byte(response))
	switch {
	case errors.Is(err, passkey.ErrCeremony):
		a.recordPasskey(r, tenant, action, audit.Failure, user, pgtype.UUID{}, "invalid_ceremony", nil)
		a.fail(w, r, http.StatusBadRequest, tenant, s, user, "The passkey was not made. Nothing was saved. Try again.")
	case errors.Is(err, passkey.ErrTaken):
		a.recordPasskey(r, tenant, action, audit.Failure, user, pgtype.UUID{}, "credential_taken", nil)
		a.fail(w, r, http.StatusConflict, tenant, s, user, "That passkey is registered already.")
	case errors.Is(err, passkey.ErrLimit):
		a.recordPasskey(r, tenant, action, audit.Failure, user, pgtype.UUID{}, "limit", nil)
		a.fail(w, r, http.StatusConflict, tenant, s, user, "You have the most passkeys that are allowed. Remove one to add another.")
	case errors.Is(err, passkey.ErrNoUser):
		a.fail(w, r, http.StatusConflict, tenant, s, user, "A passkey cannot be added now.")
	case err != nil:
		a.serverError(w, "cannot keep a passkey", tenant, err)
	default:
		a.recordPasskey(r, tenant, action, audit.Success, user, got.ID, "", map[string]any{
			"backup_eligible": got.BackupEligible, "user_verified": got.UserVerified,
		})
		a.home(w, r, http.StatusOK, tenant, s, user.ID, "The passkey is added.", "")
	}
}

// removePasskey removes one passkey of the user, after the proof that a link
// needs as well.
func (a *Account) removePasskey(w http.ResponseWriter, r *http.Request, tenant string, s sso.Session, user directory.User, raw, secret string) {
	const action = "passkey.remove"
	if a.o.Passkeys == nil {
		page.Error(w, http.StatusBadRequest, "Cannot change the account", "The form is not valid.")
		return
	}
	if !a.reauthenticate(w, r, tenant, action, "passkeys", s, user, secret) {
		return
	}
	var id pgtype.UUID
	if id.Scan(raw) != nil {
		a.fail(w, r, http.StatusNotFound, tenant, s, user, "That passkey does not exist.")
		return
	}
	switch _, err := a.o.Passkeys.Remove(r.Context(), tenant, user.ID, id); {
	case errors.Is(err, passkey.ErrNotFound):
		a.fail(w, r, http.StatusNotFound, tenant, s, user, "That passkey does not exist.")
	case errors.Is(err, directory.ErrLastSignInMethod):
		a.recordPasskey(r, tenant, action, audit.Failure, user, id, "last_sign_in_method", nil)
		a.fail(w, r, http.StatusConflict, tenant, s, user, "That is your only way to sign in. Add another one first.")
	case err != nil:
		a.serverError(w, "cannot remove a passkey", tenant, err)
	default:
		a.recordPasskey(r, tenant, action, audit.Success, user, id, "", nil)
		a.home(w, r, http.StatusOK, tenant, s, user.ID, "The passkey is removed.", "")
	}
}

// displayName is what the authenticator shows next to the account name.
func displayName(u directory.User) string {
	if u.Name != "" {
		return u.Name
	}
	return signin.Account(u)
}
