package api

import (
	"errors"
	"net/netip"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/phone"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/sms"
)

// WithPhones gives the API the phone numbers, the settings of the text message
// webhook and the sender of its test message. Without them the routes answer not found.
func (a *API) WithPhones(p *phone.Service, s *sms.Store, sender *sms.Sender) *API {
	a.phones, a.sms, a.smsSender = p, s, sender
	return a
}

type smsBody struct {
	WebhookURL string `json:"webhook_url"`
	SecretSet  bool   `json:"secret_set" doc:"a secret is stored; it is never returned"`
}

type smsInput struct {
	WebhookURL string `json:"webhook_url" doc:"the https URL of the receiver that sends the text message; a host on the public internet, or one that the installation allow-lists for outgoing requests; no user info, no fragment" rule:"sms_url"`
	Secret     string `json:"secret,omitempty" doc:"write only; 16 to 256 characters that the receiver also knows. Every body is signed with it (header Tugra-Signature, HMAC-SHA-256). Left out, the stored secret stays" rule:"sms_secret"`
}

type smsTestBody struct {
	To string `json:"to" doc:"the one number the test message goes to, with its country code" rule:"phone_number"`
}

type phoneInput struct {
	PhoneNumber string `json:"phone_number" doc:"the number with its country code, such as +90 555 123 45 67; stored as E.164. A new number is not verified" rule:"phone_number"`
}

type phoneBody struct {
	PhoneNumber   string `json:"phone_number"`
	PhoneVerified bool   `json:"phone_number_verified"`
}

// smsStore returns the settings store. Only the system realm has settings: the
// webhook is one of the installation.
func (c *call) smsStore() (*sms.Store, error) {
	if c.sms == nil || c.tenant != directory.SystemTenant {
		return nil, directory.ErrNotFound
	}
	return c.sms, nil
}

func getSMS(c *call) (any, error) {
	s, err := c.smsStore()
	if err != nil {
		return nil, err
	}
	stored, err := s.Get(c.ctx())
	if err != nil {
		return nil, err
	}
	return smsBody{WebhookURL: stored.WebhookURL, SecretSet: true}, nil
}

func putSMS(c *call) (any, error) {
	s, err := c.smsStore()
	if err != nil {
		return nil, err
	}
	in, err := decode[smsInput](c)
	if err != nil {
		return nil, err
	}
	if err := s.Put(c.ctx(), sms.Settings{WebhookURL: in.WebhookURL, Secret: in.Secret}); err != nil {
		return nil, err
	}
	// The address of the webhook can hold a token, so it is not recorded.
	c.details = map[string]any{"secret_changed": in.Secret != ""}
	return getSMS(c)
}

func deleteSMS(c *call) (any, error) {
	s, err := c.smsStore()
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"removed": true}
	return nil, s.Delete(c.ctx())
}

// testSMS sends one message to the number that the request names, straight to
// the webhook. The number is personal data and is not recorded.
func testSMS(c *call) (any, error) {
	s, err := c.smsStore()
	if err != nil {
		return nil, err
	}
	in, err := decode[smsTestBody](c)
	if err != nil {
		return nil, err
	}
	to, err := phone.Normalize(in.To)
	if err != nil {
		return nil, err
	}
	cfg, err := s.Effective(c.ctx())
	if err != nil {
		return nil, err
	}
	caller := ratelimit.Subjects{User: c.p.Realm + "/" + c.p.Subject, Address: to}
	if _, err := c.mail.Limiter.Allow(c.ctx(), ratelimit.SMSTest, c.tenant, caller); err != nil {
		return nil, err
	}
	locale, err := c.defaultLocale()
	if err != nil {
		return nil, err
	}
	return nil, c.smsSender.Send(c.ctx(), cfg, sms.Message{
		To: to, Text: i18n.Text(locale, i18n.M("sms.test")), Tenant: c.tenant, RequestID: "test",
	})
}

func (c *call) phoneService() (*phone.Service, error) {
	if c.phones == nil || c.tenant == directory.SystemTenant {
		return nil, directory.ErrNotFound
	}
	return c.phones, nil
}

func putPhone(c *call) (any, error) {
	svc, err := c.phoneService()
	if err != nil {
		return nil, err
	}
	in, err := decode[phoneInput](c)
	if err != nil {
		return nil, err
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	n, err := svc.Set(c.ctx(), c.tenant, id, in.PhoneNumber)
	if err != nil {
		return nil, err
	}
	// Not the number: it is personal data.
	c.details = map[string]any{"verified": n.Verified}
	return phoneBody{PhoneNumber: n.E164, PhoneVerified: n.Verified}, nil
}

func deletePhone(c *call) (any, error) {
	svc, err := c.phoneService()
	if err != nil {
		return nil, err
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	if err := svc.Clear(c.ctx(), c.tenant, id); errors.Is(err, phone.ErrNoPhone) {
		return nil, directory.ErrNotFound
	} else if err != nil {
		return nil, err
	}
	return nil, nil
}

// sendPhoneVerification sends the user a code at their number, as the account
// page does, but the caller is not the owner of the number, so the answer is
// the same for a number that another user holds.
func sendPhoneVerification(c *call) (any, error) {
	svc, err := c.phoneService()
	if err != nil {
		return nil, err
	}
	id, err := c.manageUser()
	if err != nil {
		return nil, err
	}
	return nil, svc.Send(c.ctx(), c.tenant, id, netip.Addr{})
}

// addPhones says in the answers which number the users have.
func (c *call) addPhones(users []directory.User, out []userBody) error {
	if c.phones == nil || c.tenant == directory.SystemTenant || len(users) == 0 {
		return nil
	}
	ids := make([]pgtype.UUID, len(users))
	for i, u := range users {
		ids[i] = u.ID
	}
	rows, err := dbgen.New(c.pool).ListUserPhones(c.ctx(), dbgen.ListUserPhonesParams{TenantID: c.tenant, UserIds: ids})
	if err != nil {
		return err
	}
	byUser := map[pgtype.UUID]dbgen.ListUserPhonesRow{}
	for _, r := range rows {
		byUser[r.UserID] = r
	}
	for i, u := range users {
		if r, ok := byUser[u.ID]; ok {
			out[i].PhoneNumber, out[i].PhoneVerified = r.Phone, r.Verified
		}
	}
	return nil
}

// phoneReason names why a phone request failed, for the audit event.
func phoneReason(err error) string {
	switch {
	case errors.Is(err, sms.ErrNotConfigured):
		return "not_configured"
	case errors.Is(err, sms.ErrNoRecipient), errors.Is(err, phone.ErrNoPhone):
		return "no_recipient"
	case errors.Is(err, phone.ErrAlreadyVerified):
		return "already_verified"
	}
	return ""
}
