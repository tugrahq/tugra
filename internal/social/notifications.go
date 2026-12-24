package social

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// NotificationPath is where Apple sends its server-to-server notifications,
// below the issuer of a tenant. The administrator enters the whole address in
// the Apple developer portal.
const NotificationPath = login.SocialPath + "/apple/notifications"

// PurposeNotification keeps the events that were handled, by their jti.
const PurposeNotification = "social_notification"

// maxNotification is the largest body that is read. A signed token of Apple is
// about 1 KB.
const maxNotification = 16 << 10

// The results that the metric of the notifications counts.
const (
	notifyHandled     = "handled"
	notifyReplayed    = "replayed"
	notifyStale       = "stale"
	notifyInvalid     = "invalid"
	notifyRate        = "rate_limited"
	notifyUnavailable = "provider_unavailable"
	notifyError       = "error"
)

// Notify serves the server-to-server notifications of Apple. The caller proves
// nothing but a signature of Apple, so the endpoint trusts nothing before the
// token is verified: by the keys of Apple, iss, aud (the Services ID and the
// additional client ids of the tenant) and its age. A well-formed signed event
// is answered with 200 whether or not Tugra knows the person, so that nobody can
// learn who has an account. Anything else is a 400 without a word, a rate limit
// is a 429 and a failure of Tugra a 500 or 503, which Apple retries.
//
// consent-revoked and account-delete unlink the identity and end the sessions
// that Apple signed in; email-disabled and email-enabled are only audited. A
// replayed event does nothing, also across replicas.
func (e *Endpoint) Notify(w http.ResponseWriter, r *http.Request, tenant, _ string) {
	const name = idpstore.Apple
	w.Header().Set("Cache-Control", "no-store")
	if !e.allowQuiet(w, r, tenant) {
		e.notified(notifyRate, "")
		return
	}
	prov, ok := e.o.Providers.Provider(name)
	verifier, canVerify := prov.(idp.EventVerifier)
	if !ok || !canVerify {
		http.NotFound(w, r)
		return
	}
	raw, ok := readNotification(w, r)
	if !ok {
		e.refuse(w, r, tenant, "payload_invalid")
		return
	}
	// Notifications are not turned on and off: a tenant that has set Apple up
	// and turned it off still has to learn that a person left.
	cfg, err := e.o.Store.Get(r.Context(), tenant, name)
	if errors.Is(err, directory.ErrNotFound) {
		e.refuse(w, r, tenant, "provider_not_set_up")
		return
	}
	if err != nil {
		e.failed(w, "cannot read the settings of Apple", tenant, err)
		return
	}
	event, err := verifier.VerifyEvent(r.Context(), idp.ClientConfig{ClientID: cfg.ClientID, AdditionalClientIDs: cfg.AdditionalClientIDs}, raw)
	switch {
	case err == nil:
	case errors.Is(err, idp.ErrInvalidToken) || errors.Is(err, idp.ErrBadClient):
		e.refuse(w, r, tenant, "token_invalid")
		return
	case errors.Is(err, idp.ErrUnavailable):
		w.Header().Set("Retry-After", "5")
		e.notified(notifyUnavailable, "")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	default:
		e.failed(w, "cannot validate a notification", tenant, err)
		return
	}
	// The jti is kept for as long as the event could be accepted.
	first, err := e.o.Tokens.Seen(r.Context(), tenant, PurposeNotification, event.ID, idp.MaxEventAge+2*time.Minute)
	if err != nil {
		e.failed(w, "cannot remember a notification", tenant, err)
		return
	}
	if !first {
		e.notified(notifyReplayed, event.Type)
		w.WriteHeader(http.StatusOK)
		return
	}
	if err := e.act(r, tenant, name, event); err != nil {
		// Apple delivers it again, and the retry must not look like a replay.
		if _, forgetErr := e.o.Tokens.Forget(r.Context(), tenant, PurposeNotification, event.ID); forgetErr != nil {
			e.o.Logger.Error("cannot take back a notification", "tenant", logsafe.Clean(tenant), "error", forgetErr.Error())
		}
		e.failed(w, "cannot handle a notification", tenant, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// act does what an event asks for and audits it.
func (e *Endpoint) act(r *http.Request, tenant, provider string, event idp.Event) error {
	known := event.Known()
	kind := "unknown"
	if known {
		kind = event.Type
	}
	details := map[string]any{"idp": provider, "event": kind}
	result := notifyHandled
	var revoked directory.Revoked
	if event.Type == idp.EventConsentRevoked || event.Type == idp.EventAccountDelete {
		at := event.Time
		if at.IsZero() {
			at = event.IssuedAt
		}
		var err error
		if revoked, err = directory.RevokeProviderIdentity(r.Context(), e.o.Pool, tenant, provider, event.Subject, at); err != nil {
			return err
		}
		details["user_found"] = revoked.Found
		if revoked.Stale {
			details["stale"] = true
			result = notifyStale
		}
	}
	actor := audit.Actor{Type: audit.Anonymous, Realm: tenant}
	e.o.Audit.Record(r.Context(), audit.Event{
		Tenant: tenant, Action: "idp.notification", Outcome: audit.Success, Actor: actor,
		Target: audit.Target{Type: "idp", ID: provider}, Details: details,
	})
	if revoked.Found {
		user := directory.UUIDString(revoked.User)
		e.o.Audit.Record(r.Context(), audit.Event{
			Tenant: tenant, Action: "identity.revoke", Outcome: audit.Success, Actor: actor,
			Target:  audit.Target{Type: "user", ID: user},
			Details: map[string]any{"idp": provider, "event": kind, "suspended": revoked.Suspended},
		})
		if revoked.Suspended {
			e.o.Audit.Record(r.Context(), audit.Event{
				Tenant: tenant, Action: "user.state_set", Outcome: audit.Success, Actor: actor,
				Target:  audit.Target{Type: "user", ID: user},
				Details: map[string]any{"state": "suspended", "reason": "last_sign_in_method", "idp": provider},
			})
		}
	}
	e.notified(result, kind)
	return nil
}

// refuse answers a request that is not a well-formed signed event. It says
// nothing, and the audit has the reason.
func (e *Endpoint) refuse(w http.ResponseWriter, r *http.Request, tenant, reason string) {
	e.notified(notifyInvalid, "")
	e.o.Audit.RecordAnonymousFailure(r.Context(), e.o.ClientIP.Addr(r), audit.Event{
		Tenant: tenant, Action: "idp.notification", Outcome: audit.Failure,
		Actor:   audit.Actor{Type: audit.Anonymous, Realm: tenant},
		Target:  audit.Target{Type: "idp", ID: idpstore.Apple},
		Details: map[string]any{"idp": idpstore.Apple, "reason": reason},
	})
	w.WriteHeader(http.StatusBadRequest)
}

// failed logs a failure of Tugra and answers 500, so that Apple tries again.
func (e *Endpoint) failed(w http.ResponseWriter, message, tenant string, err error) {
	e.notified(notifyError, "")
	e.o.Logger.Error(message, "tenant", logsafe.Clean(tenant), "error", err.Error())
	w.WriteHeader(http.StatusInternalServerError)
}

func (e *Endpoint) notified(result, event string) {
	if e.o.ObserveNotification != nil {
		e.o.ObserveNotification(event, result)
	}
}

// allowQuiet is allow for an endpoint that has no page: a refusal is a bare 429.
func (e *Endpoint) allowQuiet(w http.ResponseWriter, r *http.Request, tenant string) bool {
	_, err := e.o.Limiter.Allow(r.Context(), ratelimit.SocialNotification, tenant, ratelimit.Subjects{Source: e.o.ClientIP.Addr(r)})
	var limited *ratelimit.LimitedError
	switch {
	case err == nil:
		return true
	case errors.As(err, &limited):
		w.Header().Set("Retry-After", strconv.Itoa(limited.Seconds()))
		w.WriteHeader(http.StatusTooManyRequests)
	case isForeignKey(err):
		// A tenant that does not exist has no counters.
		w.WriteHeader(http.StatusBadRequest)
	default:
		e.failed(w, "cannot count a notification", tenant, err)
	}
	return false
}

func isForeignKey(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// readNotification reads the token from the body: the JSON object
// {"payload": "<token>"} that Apple sends, or a form with the field payload. It
// is not ok for anything else, a repeated field or a body that is too large.
func readNotification(w http.ResponseWriter, r *http.Request) (string, bool) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return "", false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxNotification)
	switch media {
	case "application/json":
		var body struct {
			Payload string `json:"payload"`
		}
		dec := json.NewDecoder(r.Body)
		if dec.Decode(&body) != nil || dec.More() || body.Payload == "" {
			return "", false
		}
		return body.Payload, true
	case "application/x-www-form-urlencoded":
		if r.ParseForm() != nil {
			return "", false
		}
		values := r.PostForm["payload"]
		if len(values) != 1 || values[0] == "" {
			return "", false
		}
		return values[0], true
	}
	return "", false
}
