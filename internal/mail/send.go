package mail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	netmail "net/mail"
	"net/netip"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// Why a message was not sent. The text of the server is never part of an error,
// because it can repeat what it was told.
const (
	ReasonAddress  = "address_not_allowed"
	ReasonSender   = "sender_not_allowed"
	ReasonConnect  = "connection_failed"
	ReasonTLS      = "tls_failed"
	ReasonAuth     = "authentication_failed"
	ReasonRejected = "message_rejected"
)

// sendTimeout bounds one message, from resolving the name to the last answer.
// It is shorter than the time the server has to answer a request.
const sendTimeout = 20 * time.Second

// SendError reports that a message was not sent.
type SendError struct{ Reason string }

func (e *SendError) Error() string { return "the message was not sent: " + e.Reason }

// Message is a plain text message to one recipient.
type Message struct{ To, Subject, Text string }

// Sender sends messages. The zero value is ready to use.
type Sender struct {
	// RootCAs verify the certificate of the server, the system roots if nil.
	RootCAs *x509.CertPool
	// Resolve looks up a host name, with the system resolver if nil.
	Resolve func(context.Context, string) ([]netip.Addr, error)
}

// Send delivers one message now, with cfg. It does not retry. The error is a
// *SendError.
func (s Sender) Send(ctx context.Context, cfg Effective, m Message) error {
	failed := func(reason string) error { return &SendError{Reason: reason} }
	if cfg.SenderForbidden {
		return failed(ReasonSender)
	}
	if !ValidAddress(m.To) || !ValidAddress(cfg.From) || strings.ContainsAny(m.Subject+cfg.FromName, "\r\n") {
		return failed(ReasonRejected)
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	conn, reason := s.dial(ctx, cfg)
	if reason != "" {
		return failed(reason)
	}
	defer func() { _ = conn.Close() }()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return failed(ReasonConnect)
	}
	client, reason := s.open(ctx, conn, cfg)
	if reason != "" {
		return failed(reason)
	}
	if err := deliver(client, cfg, m); err != nil {
		return failed(ReasonRejected)
	}
	_ = client.Quit() // the message is accepted already
	return nil
}

// open starts the SMTP session over conn: TLS first, then authentication.
// Nothing is sent in clear but the greeting.
func (s Sender) open(ctx context.Context, conn net.Conn, cfg Effective) (*smtp.Client, string) {
	config := &tls.Config{ServerName: cfg.Host, RootCAs: s.RootCAs, MinVersion: tls.VersionTLS12}
	if cfg.Security == ImplicitTLS {
		secured := tls.Client(conn, config)
		if err := secured.HandshakeContext(ctx); err != nil {
			return nil, ReasonTLS
		}
		conn = secured
	}
	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return nil, ReasonConnect
	}
	// Some servers refuse the default name "localhost".
	if err := client.Hello(domain(cfg.From)); err != nil {
		return nil, ReasonConnect
	}
	if cfg.Security != ImplicitTLS {
		// A server without STARTTLS is not used.
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return nil, ReasonTLS
		}
		if err := client.StartTLS(config); err != nil {
			return nil, ReasonTLS
		}
	}
	return client, authenticate(client, cfg)
}

func authenticate(client *smtp.Client, cfg Effective) string {
	if cfg.Username == "" {
		return ""
	}
	if ok, _ := client.Extension("AUTH"); !ok {
		return ReasonAuth
	}
	if err := client.Auth(smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)); err != nil {
		return ReasonAuth
	}
	return ""
}

// dial resolves the host once and connects to an address that was checked, so
// that a name cannot change between the check and the connection.
func (s Sender) dial(ctx context.Context, cfg Effective) (net.Conn, string) {
	addrs, err := s.resolve(ctx, cfg.Host)
	if err != nil || len(addrs) == 0 {
		return nil, ReasonConnect
	}
	if !cfg.Trusted {
		for _, a := range addrs {
			if !Public(a) {
				return nil, ReasonAddress
			}
		}
	}
	var dialer net.Dialer
	for _, a := range addrs {
		dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		conn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(a.Unmap().String(), strconv.Itoa(cfg.Port)))
		cancel()
		if err == nil {
			return conn, ""
		}
	}
	return nil, ReasonConnect
}

func (s Sender) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	if s.Resolve != nil {
		return s.Resolve(ctx, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func deliver(client *smtp.Client, cfg Effective, m Message) error {
	body, err := compose(cfg, m, time.Now())
	if err != nil {
		return err
	}
	if err := client.Mail(cfg.From); err != nil {
		return err
	}
	if err := client.Rcpt(m.To); err != nil {
		return err
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	_, writeErr := w.Write(body)
	return errors.Join(writeErr, w.Close())
}

// compose writes the message. The caller has checked that no value of a header
// can end its line.
func compose(cfg Effective, m Message, now time.Time) ([]byte, error) {
	var b bytes.Buffer
	from := netmail.Address{Name: cfg.FromName, Address: cfg.From}
	for _, h := range [][2]string{
		{"From", from.String()},
		{"To", "<" + m.To + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", m.Subject)},
		{"Date", now.Format(time.RFC1123Z)},
		{"Message-ID", "<" + rand.Text() + "@" + domain(cfg.From) + ">"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
	} {
		_, _ = fmt.Fprintf(&b, "%s: %s\r\n", h[0], h[1])
	}
	b.WriteString("\r\n")
	q := quotedprintable.NewWriter(&b)
	if _, err := q.Write([]byte(m.Text)); err != nil {
		return nil, err
	}
	err := q.Close()
	return b.Bytes(), err
}
