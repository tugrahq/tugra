package idp

import (
	"errors"
	"testing"
)

func eventPayload(events string) []byte {
	return []byte(`{"iss":"https://appleid.apple.com","aud":"client-1","iat":1700000000,"jti":"j-1","events":` + events + `}`)
}

func TestDecodeEventClaims(t *testing.T) {
	t.Run("events as a string, as Apple sends them", func(t *testing.T) {
		c, err := decodeEventClaims(eventPayload(`"{\"type\":\"consent-revoked\",\"sub\":\"001.abc\",\"event_time\":1700000000123}"`))
		if err != nil || c.event.Type != EventConsentRevoked || c.event.Subject != "001.abc" || c.jti != "j-1" || c.event.Time.UnixMilli() != 1700000000123 {
			t.Fatalf("claims = %+v, %v", c, err)
		}
	})
	t.Run("events as an object, with the email fields", func(t *testing.T) {
		c, err := decodeEventClaims(eventPayload(`{"type":"email-disabled","sub":"s","email":"a@privaterelay.appleid.com","is_private_email":"true"}`))
		if err != nil || !c.event.PrivateEmail || c.event.Email != "a@privaterelay.appleid.com" || !c.event.Known() {
			t.Fatalf("claims = %+v, %v", c, err)
		}
	})
	t.Run("a new type is kept, and is not known", func(t *testing.T) {
		c, err := decodeEventClaims(eventPayload(`{"type":"something-new","sub":"s"}`))
		if err != nil || c.event.Known() {
			t.Fatalf("claims = %+v, %v", c, err)
		}
	})
	for name, payload := range map[string]string{
		"not an object":         `[]`,
		"a repeated claim":      `{"jti":"a","jti":"b","events":{"type":"x","sub":"s"}}`,
		"no events":             `{"jti":"a"}`,
		"events is a number":    `{"events":1}`,
		"events is a bad text":  `{"events":"not json"}`,
		"events repeats a key":  `{"events":"{\"type\":\"a\",\"type\":\"b\",\"sub\":\"s\"}"}`,
		"no type":               `{"events":{"sub":"s"}}`,
		"a control in the type": `{"events":{"type":"a\u0000b","sub":"s"}}`,
		"jti is a number":       `{"jti":1,"events":{"type":"x","sub":"s"}}`,
		"iat is text":           `{"iat":"x","events":{"type":"x","sub":"s"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeEventClaims([]byte(payload)); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func FuzzDecodeEventClaims(f *testing.F) {
	f.Add(eventPayload(`"{\"type\":\"consent-revoked\",\"sub\":\"001.abc\",\"event_time\":1700000000123}"`))
	f.Add(eventPayload(`{"type":"email-enabled","sub":"s","email":"a@b.c","is_private_email":true}`))
	f.Add([]byte(`{"events":"{\"type\":\"a\",\"type\":\"b\"}","aud":[1]}`))
	f.Add([]byte(`{"events":{"type":"x","sub":"s","event_time":1e999},"iat":-1}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := decodeEventClaims(in)
		if err != nil {
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err = %v", err)
			}
			return
		}
		if c.event.Type == "" || len(c.event.Type) > 64 || !printable(c.event.Type) || len(c.event.Email) > 320 || !printable(c.event.Email) {
			t.Fatalf("accepted %+v", c.event)
		}
	})
}
