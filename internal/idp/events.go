package idp

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

// The types of event that Apple sends to the server-to-server endpoint.
const (
	// EventConsentRevoked: the person stopped using Apple ID with the app.
	EventConsentRevoked = "consent-revoked"
	// EventAccountDelete: the person deleted the Apple account.
	EventAccountDelete = "account-delete"
	// EventEmailDisabled and EventEmailEnabled: the person turned the private
	// relay of email on or off for the app.
	EventEmailDisabled = "email-disabled"
	EventEmailEnabled  = "email-enabled"
)

// Limits of event validation.
const (
	// MaxEventAge is how old an event may be (its iat) when it is accepted.
	// Apple retries a delivery that failed, so it is not short; the replay
	// table keeps the jti for as long as the event could be accepted.
	MaxEventAge = 24 * time.Hour
	maxEventID  = 255
)

// Event is one validated server-to-server event.
type Event struct {
	// ID is the jti of the token. Every event of Apple has one.
	ID string
	// Type is one of the Event constants, or what Apple sent if it is new (a
	// short printable string).
	Type string
	// Subject is the sub of the person at the provider.
	Subject string
	// Email and PrivateEmail are given for the email events.
	Email        string
	PrivateEmail bool
	// IssuedAt is the iat of the token, Time the event_time (zero if absent).
	IssuedAt, Time time.Time
}

// Known says whether Type is one of the events that Tugra acts on or records.
func (e Event) Known() bool {
	return slices.Contains([]string{EventConsentRevoked, EventAccountDelete, EventEmailDisabled, EventEmailEnabled}, e.Type)
}

// EventVerifier is implemented by a provider that sends server-to-server
// events. Of the providers in this package that is Apple.
type EventVerifier interface {
	// VerifyEvent validates the signed token of a notification: the signature
	// by the keys of the provider, iss, aud (cfg.ClientID and
	// cfg.AdditionalClientIDs) and iat (not in the future, at most MaxEventAge
	// old), and returns its event. It does not check that the token was seen
	// before: that is for the caller, with the ID of the event.
	VerifyEvent(ctx context.Context, cfg ClientConfig, token string) (Event, error)
}

// appleProvider is the Apple provider: it also verifies events.
type appleProvider struct{ *provider }

// VerifyEvent validates a server-to-server notification of Apple. See
// EventVerifier.
func (p appleProvider) VerifyEvent(ctx context.Context, cfg ClientConfig, raw string) (Event, error) {
	if cfg.ClientID == "" {
		return Event{}, ErrBadClient
	}
	payload, err := p.ver.payload(ctx, raw)
	if err != nil {
		return Event{}, err
	}
	rc, err := decodeEventClaims(payload)
	if err != nil {
		return Event{}, err
	}
	rules := tokenRules{issuers: p.ver.issuers, audience: cfg.ClientID, extraAudiences: cfg.AdditionalClientIDs}
	now := p.ver.now()
	switch {
	case !slices.Contains(rules.issuers, rc.iss) || rc.iss == "":
		return Event{}, invalid("issuer")
	case !slices.ContainsFunc(rc.aud, rules.audienceOK):
		return Event{}, invalid("audience")
	case rc.iat.IsZero() || rc.iat.After(now.Add(clockSkew)) || now.Sub(rc.iat) > MaxEventAge:
		return Event{}, invalid("issue time")
	case rc.jti == "" || len(rc.jti) > maxEventID || !printable(rc.jti):
		return Event{}, invalid("token id")
	case !validSubject(rc.event.Subject):
		return Event{}, invalid("subject")
	}
	e := rc.event
	e.ID, e.IssuedAt = rc.jti, rc.iat
	return e, nil
}

// eventClaims are the claims of an event token.
type eventClaims struct {
	iss, jti string
	aud      []string
	iat      time.Time
	event    Event
}

// decodeEventClaims reads the payload of an event token. It is as strict as
// decodeClaims. Apple sends events as a string that holds a JSON object; an
// object is accepted too.
func decodeEventClaims(payload []byte) (eventClaims, error) {
	fields, err := readObject(payload)
	if err != nil {
		return eventClaims{}, err
	}
	var c eventClaims
	for name, dst := range map[string]*string{"iss": &c.iss, "jti": &c.jti} {
		if raw, ok := fields[name]; ok && !isNull(raw) {
			if err := json.Unmarshal(raw, dst); err != nil {
				return eventClaims{}, invalid("claim %s is not a string", name)
			}
		}
	}
	if raw, ok := fields["aud"]; ok && !isNull(raw) {
		if err := json.Unmarshal(raw, &c.aud); err != nil {
			var one string
			if err := json.Unmarshal(raw, &one); err != nil {
				return eventClaims{}, invalid("claim aud is not a string or a list of strings")
			}
			c.aud = []string{one}
		}
	}
	if raw, ok := fields["iat"]; ok && !isNull(raw) {
		if c.iat, err = numericDate(raw); err != nil {
			return eventClaims{}, invalid("claim iat is not a date")
		}
	}
	raw, ok := fields["events"]
	if !ok || isNull(raw) {
		return eventClaims{}, invalid("no events")
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		raw = json.RawMessage(text)
	}
	if c.event, err = decodeEvent(raw); err != nil {
		return eventClaims{}, err
	}
	return c, nil
}

func decodeEvent(raw json.RawMessage) (Event, error) {
	fields, err := readObject(raw)
	if err != nil {
		return Event{}, invalid("events are not one object")
	}
	var e Event
	for name, dst := range map[string]*string{"type": &e.Type, "sub": &e.Subject, "email": &e.Email} {
		if v, ok := fields[name]; ok && !isNull(v) {
			if err := json.Unmarshal(v, dst); err != nil {
				return Event{}, invalid("event field %s is not a string", name)
			}
		}
	}
	if len(e.Type) == 0 || len(e.Type) > 64 || !printable(e.Type) {
		return Event{}, invalid("event type")
	}
	e.PrivateEmail = truthy(fields["is_private_email"])
	if v, ok := fields["event_time"]; ok && !isNull(v) {
		// Milliseconds since the epoch. A value that is not a date is no reason
		// to refuse a signed event, it is only not kept.
		var ms float64
		if json.Unmarshal(v, &ms) == nil && ms >= 0 && ms < maxNumericDay*1000 {
			e.Time = time.UnixMilli(int64(ms)).UTC()
		}
	}
	if len(e.Email) > 320 || !printable(e.Email) {
		e.Email = ""
	}
	return e, nil
}

// printable says whether s has only printable characters.
func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0xfffd {
			return false
		}
	}
	return true
}
