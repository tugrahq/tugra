// Package passkeytest is a software authenticator for tests: it makes the
// registration and assertion responses that a browser sends, with "none"
// attestation, so that tests run the real checks of the library without a
// browser. It is a test helper and is not used by the server.
package passkeytest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/url"
	"strings"
)

// Flags of the authenticator data.
const (
	UserPresent  = 0x01
	UserVerified = 0x04
	BackupEli    = 0x08
	BackupState  = 0x10
)

// Authenticator holds one credential.
type Authenticator struct {
	// ID is the credential id.
	ID  []byte
	key *ecdsa.PrivateKey
	// Origin is what the client data says; RPID is what the data is hashed
	// with. Tests change them to make a wrong response.
	Origin, RPID string
	// Flags are written to the authenticator data (user presence is added).
	Flags byte
	// Count is the sign counter. Each response adds one, unless Fixed is set.
	Count uint32
	Fixed bool
	// UserHandle is returned by assertions, as discoverable credentials do.
	UserHandle []byte
	// Transports are reported by the registration.
	Transports []string
}

// New returns an authenticator for the public URL, with user verification.
func New(publicURL string) *Authenticator {
	u, err := url.Parse(publicURL)
	if err != nil {
		panic(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	id := make([]byte, 32)
	_, _ = rand.Read(id)
	return &Authenticator{
		ID: id, key: key, Origin: u.Scheme + "://" + u.Host, RPID: strings.ToLower(u.Hostname()),
		Flags: UserVerified, Transports: []string{"internal"},
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// options is the part of the options that the authenticator reads.
type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		User      struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

// Create answers the options for navigator.credentials.create() with the
// response that the client sends back.
func (a *Authenticator) Create(options []byte) []byte {
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		panic(err)
	}
	// A discoverable credential keeps the user handle of its registration.
	if h, err := base64.RawURLEncoding.DecodeString(o.PublicKey.User.ID); err == nil && a.UserHandle == nil {
		a.UserHandle = h
	}
	cose := cborMap(
		cborInt(1), cborInt(2), cborInt(3), cborInt(-7), cborInt(-1), cborInt(1),
		cborInt(-2), cborBytes(pad32(a.key.X.Bytes())), cborInt(-3), cborBytes(pad32(a.key.Y.Bytes())),
	)
	flags := a.Flags | UserPresent | 0x40 // attested credential data
	data := a.header(flags)
	data = append(data, make([]byte, 16)...) // the AAGUID of no model
	data = binary.BigEndian.AppendUint16(data, uint16(len(a.ID)))
	data = append(data, a.ID...)
	data = append(data, cose...)
	attestation := cborMap(cborText("fmt"), cborText("none"), cborText("attStmt"), cborMap(), cborText("authData"), cborBytes(data))
	out, _ := json.Marshal(map[string]any{
		"id": b64(a.ID), "rawId": b64(a.ID), "type": "public-key",
		"response": map[string]any{
			"attestationObject": b64(attestation), "clientDataJSON": b64(a.clientData("webauthn.create", o.PublicKey.Challenge)),
			"transports": a.Transports,
		},
		"clientExtensionResults": map[string]any{},
	})
	return out
}

// Get answers the options for navigator.credentials.get() with the assertion.
func (a *Authenticator) Get(options []byte) []byte {
	var o creationOptions
	if err := json.Unmarshal(options, &o); err != nil {
		panic(err)
	}
	data := a.header(a.Flags | UserPresent)
	client := a.clientData("webauthn.get", o.PublicKey.Challenge)
	hash := sha256.Sum256(client)
	signed := sha256.Sum256(append(append([]byte{}, data...), hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, signed[:])
	if err != nil {
		panic(err)
	}
	response := map[string]any{"authenticatorData": b64(data), "clientDataJSON": b64(client), "signature": b64(sig)}
	if a.UserHandle != nil {
		response["userHandle"] = b64(a.UserHandle)
	}
	out, _ := json.Marshal(map[string]any{
		"id": b64(a.ID), "rawId": b64(a.ID), "type": "public-key", "response": response,
		"clientExtensionResults": map[string]any{},
	})
	return out
}

// header is the authenticator data before the attested credential data.
func (a *Authenticator) header(flags byte) []byte {
	if !a.Fixed {
		a.Count++
	}
	hash := sha256.Sum256([]byte(a.RPID))
	out := append([]byte{}, hash[:]...)
	out = append(out, flags)
	return binary.BigEndian.AppendUint32(out, a.Count)
}

func (a *Authenticator) clientData(kind, challenge string) []byte {
	out, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": a.Origin, "crossOrigin": false})
	return out
}

func pad32(b []byte) []byte {
	return append(make([]byte, 32-len(b)), b...)
}

// A small CBOR encoder: integers, byte and text strings, and maps whose keys
// and values are given in order. It is all that a "none" attestation needs.

func cborHead(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n < 1<<8:
		return []byte{m | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{m | 25}, uint16(n))
	default:
		return binary.BigEndian.AppendUint32([]byte{m | 26}, uint32(n))
	}
}

func cborInt(n int64) []byte {
	if n >= 0 {
		return cborHead(0, uint64(n))
	}
	return cborHead(1, uint64(-1-n))
}

func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }

func cborText(s string) []byte { return append(cborHead(3, uint64(len(s))), s...) }

// cborMap takes the encoded keys and values in turn.
func cborMap(items ...[]byte) []byte {
	out := cborHead(5, uint64(len(items)/2))
	for _, item := range items {
		out = append(out, item...)
	}
	return out
}
