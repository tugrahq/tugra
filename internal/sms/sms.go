// Package sms sends text messages through a webhook that the administrator of
// the installation names. Tugra has no SMS provider and ships none: the webhook
// is a small receiver that hands the message to the provider of the owner (see
// docs/guides/sms.md). The body is JSON and is signed with a shared secret, so
// the receiver knows that a message comes from Tugra.
//
// The settings are the ones of the installation, kept in the row of the tenant
// "system". Without them the feature is off.
package sms

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
)

// Purpose names the webhook in the metric of internal/egress.
const Purpose = "sms"

// Header is the header that carries the signature.
const Header = "Tugra-Signature"

// Limits of the settings, for the API description.
const (
	MaxURL       = 2048
	MinSecret    = 16
	MaxSecret    = 256
	maxBodyBytes = 4 << 10
)

// ErrNotConfigured reports that the installation has no webhook.
var ErrNotConfigured = errors.New("no SMS webhook is configured")

// Settings are the webhook and the secret that signs what it gets.
type Settings struct {
	WebhookURL string
	Secret     string
}

// Message is what the webhook gets, as JSON.
type Message struct {
	// To is the phone number in E.164 form.
	To   string `json:"to"`
	Text string `json:"text"`
	// Tenant is the tenant of the user, which the receiver may show or ignore.
	Tenant string `json:"tenant"`
	// RequestID is the same for every attempt to send one message, so that a
	// receiver can drop a repeat.
	RequestID string `json:"request_id"`
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", directory.ErrInvalid, fmt.Sprintf(format, args...))
}

// Validate checks the webhook URL by the rules of internal/egress, which need
// no network, and the secret. No error repeats a value.
func (s Settings) Validate(o egress.Options) error {
	if err := egress.CheckURL(s.WebhookURL, o); err != nil || len(s.WebhookURL) > MaxURL {
		return invalid("webhook_url is an https URL of a host on the public internet, without user info or fragment, or a host that TUGRA_OUTBOUND_ALLOWED_HOSTS lists")
	}
	if n := utf8.RuneCountInString(s.Secret); n < MinSecret || n > MaxSecret || !utf8.ValidString(s.Secret) || strings.ContainsFunc(s.Secret, unicode.IsControl) {
		return invalid("secret is %d to %d characters without control characters", MinSecret, MaxSecret)
	}
	return nil
}

// Sign returns the value of the signature header for a body that is sent at
// time at: "t=<unix seconds>,v1=<hex>", where v1 is HMAC-SHA-256 under the
// secret of "<unix seconds>.<body>". The receiver recomputes it and refuses an
// old timestamp.
func Sign(secret string, at time.Time, body []byte) string {
	t := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(t))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return "t=" + t + ",v1=" + hex.EncodeToString(mac.Sum(nil))
}

// Verify checks a signature header against a body, as a receiver does. It
// accepts a timestamp that is at most tolerance away from now.
func Verify(secret, header string, body []byte, now time.Time, tolerance time.Duration) bool {
	var t, v1 string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "t":
			t = v
		case "v1":
			v1 = v
		}
	}
	at, err := strconv.ParseInt(t, 10, 64)
	if err != nil || v1 == "" {
		return false
	}
	if d := now.Sub(time.Unix(at, 0)); d > tolerance || d < -tolerance {
		return false
	}
	want := Sign(secret, time.Unix(at, 0), body)
	return hmac.Equal([]byte(want), []byte("t="+t+",v1="+v1))
}

// Sender posts messages to the webhook with a client of internal/egress.
type Sender struct {
	client *http.Client
	now    func() time.Time
}

// NewSender returns a Sender. client is made by egress.NewClient with the
// purpose "sms".
func NewSender(client *http.Client) *Sender { return &Sender{client: client, now: time.Now} }

// SendError is a message that the webhook did not take. It names no answer of
// the receiver, only a class.
type SendError struct{ Reason string }

func (e *SendError) Error() string { return "sms: " + e.Reason }

// Send posts the message. A status other than 2xx, and every failure of the
// connection, is an error: the message is tried again later. The answer of the
// webhook is never read beyond its status, and is dropped on an error.
func (s *Sender) Send(ctx context.Context, cfg Settings, m Message) error {
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return &SendError{"the webhook URL is not usable"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Tugra")
	req.Header.Set(Header, Sign(cfg.Secret, s.now(), body))
	resp, err := s.client.Do(req)
	if err != nil {
		return &SendError{"the webhook cannot be reached (" + string(egress.ClassOf(err)) + ")"}
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &SendError{"the webhook answered with status " + strconv.Itoa(resp.StatusCode)}
	}
	return nil
}
