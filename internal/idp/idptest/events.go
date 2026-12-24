package idptest

import (
	"time"
)

// EventToken is the signed token of a server-to-server notification of Apple.
type EventToken struct {
	// Type is the event type, for example "consent-revoked".
	Type string
	// Subject is the sub of the person; Email and PrivateEmail are the fields of
	// the email events.
	Subject      string
	Email        string
	PrivateEmail bool
	// Audience is the aud claim; the client id of the provider if empty.
	Audience string
	// ID is the jti; a random one if empty.
	ID string
	// IssuedAt is the iat; now if zero. EventTime is the event_time; the same if
	// zero.
	IssuedAt, EventTime time.Time
	// EventsAsObject sends events as a JSON object, not as the string that Apple
	// sends.
	EventsAsObject bool
	// Raw replaces the events claim as it is, if set.
	Raw any
}

// EventToken signs a notification token of provider with the defects that are
// on (the ones that change iss, aud, the signature, the algorithm and the key).
func (f *Fake) EventToken(provider string, e EventToken) string {
	base := f.URL() + "/" + provider
	now := f.now()
	if e.IssuedAt.IsZero() {
		e.IssuedAt = now
	}
	if e.ID == "" {
		e.ID = randomToken()
	}
	if e.EventTime.IsZero() {
		e.EventTime = e.IssuedAt
	}
	event := map[string]any{"type": e.Type, "sub": e.Subject, "event_time": e.EventTime.UnixMilli()}
	if e.Email != "" {
		event["email"] = e.Email
		event["is_private_email"] = e.PrivateEmail
	}
	var events any = string(mustJSON(event))
	if e.EventsAsObject {
		events = event
	}
	if e.Raw != nil {
		events = e.Raw
	}
	claims := map[string]any{"iss": base, "aud": f.clientID(provider), "iat": e.IssuedAt.Unix(), "jti": e.ID, "events": events}
	if e.Audience != "" {
		claims["aud"] = e.Audience
	}
	f.applyClaimDefects(claims, base)

	f.mu.Lock()
	signing := f.signing
	f.mu.Unlock()
	hdr := map[string]any{"alg": "RS256", "typ": "JWT", "kid": kidOf(signing)}
	if f.has(UnknownKid) {
		hdr["kid"] = "kid-that-was-never-published"
	}
	return f.sign(hdr, claims, rsaKey(signing))
}
