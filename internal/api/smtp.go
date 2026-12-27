package api

import (
	"errors"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

func getSMTP(c *call) (any, error) {
	s, err := c.mail.Store.Get(c.ctx(), c.tenant)
	if err != nil {
		return nil, err
	}
	return smtpBody{
		Host: s.Host, Port: s.Port, Security: s.Security, Username: s.Username, From: s.From, FromName: s.FromName,
		AllowedSenderDomains: s.AllowedSenderDomains, PasswordSet: s.PasswordSet, Locked: s.Locked,
	}, nil
}

func putSMTP(c *call) (any, error) {
	in, err := decode[smtpInput](c)
	if err != nil {
		return nil, err
	}
	s := mail.Settings{
		Host: in.Host, Port: in.Port, Security: in.Security, Username: in.Username, Password: in.Password,
		From: in.From, FromName: in.FromName, AllowedSenderDomains: in.AllowedSenderDomains,
	}.Normalized()
	if err := c.mail.Store.Put(c.ctx(), c.tenant, s, c.p.System()); err != nil {
		return nil, err
	}
	// The username is left out: it is often somebody's address.
	c.details = map[string]any{"host": s.Host, "port": s.Port, "security": s.Security, "authenticated": s.Username != ""}
	if len(s.AllowedSenderDomains) > 0 {
		c.details["allowed_sender_domains"] = normalised(s.AllowedSenderDomains)
	}
	return getSMTP(c)
}

func deleteSMTP(c *call) (any, error) {
	c.details = map[string]any{"removed": true}
	return nil, c.mail.Store.Delete(c.ctx(), c.tenant)
}

// testSMTP sends one message to the address that the request names. The
// address is personal data and is not recorded.
func testSMTP(c *call) (any, error) {
	in, err := decode[smtpTestBody](c)
	if err != nil {
		return nil, err
	}
	if !mail.ValidAddress(in.To) {
		return nil, invalid("to is one email address")
	}
	cfg, err := c.mail.Store.Effective(c.ctx(), c.tenant)
	if err != nil {
		return nil, err
	}
	caller := ratelimit.Subjects{User: c.p.Realm + "/" + c.p.Subject, Address: in.To}
	if _, err := c.mail.Limiter.Allow(c.ctx(), ratelimit.SMTPTest, c.tenant, caller); err != nil {
		return nil, err
	}
	locale, err := c.defaultLocale()
	if err != nil {
		return nil, err
	}
	return nil, c.mail.Sender.Send(c.ctx(), cfg, mail.Message{
		To: in.To, Subject: i18n.Text(locale, i18n.M("mail.test.subject")),
		Text: i18n.Text(locale, i18n.M("mail.test.body")) + "\n",
	})
}

// defaultLocale is the language of a test message: that of the tenant.
func (c *call) defaultLocale() (string, error) {
	b, err := directory.GetBranding(c.ctx(), c.pool, c.tenant)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		return "", err
	}
	return b.DefaultLocale, nil
}
