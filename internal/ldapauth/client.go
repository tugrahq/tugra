package ldapauth

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/tugrahq/tugra/internal/egress"
)

// purpose names the caller for the metric of internal/egress.
const purpose = "ldap"

// The classes of a failure. The credential classes say that the server answered
// and the person is not let in; the others say that Tugra could not ask. The
// class is all that is logged or recorded: no DN, login, filter or text of the
// server.
const (
	ClassEmpty       = "empty_credentials"
	ClassNotFound    = "not_found"
	ClassAmbiguous   = "ambiguous"
	ClassBadPassword = "bad_password"
	ClassDomain      = "domain_not_allowed"
	ClassNoSubject   = "no_subject"

	ClassTLS         = "tls_failed"
	ClassServiceBind = "service_bind_failed"
	ClassSearch      = "search_failed"
	ClassBusy        = "busy"
)

// Error is a failed sign-in or test. Its text is the class.
type Error struct {
	Class       string
	credentials bool
}

func (e *Error) Error() string { return "ldap: " + e.Class }

// IsCredentials says that the server was asked and the person is not let in: no
// entry, more than one, a wrong password, an address of another domain. Any
// other error is a server that could not be used.
func IsCredentials(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.credentials
}

// ClassOf returns the class of an error of this package or of internal/egress.
func ClassOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Class
	}
	return string(egress.ClassOf(err))
}

func credentials(class string) error { return &Error{Class: class, credentials: true} }
func failed(class string) error      { return &Error{Class: class} }

// Entry is what the server says about the person that signed in.
type Entry struct {
	// Subject is the stable identifier (the subject attribute). Email and Name
	// may be empty.
	Subject, Email, Name string
}

// Options are what a Client needs.
type Options struct {
	// Policy is the installation rule for outgoing connections (egress).
	Policy *egress.Policy
	// AllowPlain lets ldap:// run without StartTLS. For tests; it is an
	// installation setting that no API can change.
	AllowPlain bool
	// Observe is told of every use of a server, with the class of the failure of
	// the connection, or "" (metrics.EgressRequest). A wrong password is not one.
	Observe func(purpose string, class egress.Class)
	// Resolver replaces the system resolver, for tests.
	Resolver egress.Resolver
}

// Client signs people in at LDAP servers. It is safe for concurrent use.
type Client struct {
	o     Options
	mu    sync.Mutex
	gates map[string]*gate
}

type gate struct {
	size int
	ch   chan struct{}
}

// NewClient returns a Client.
func NewClient(o Options) *Client { return &Client{o: o, gates: map[string]*gate{}} }

// AllowPlain says whether ldap:// without StartTLS is allowed.
func (c *Client) AllowPlain() bool { return c.o.AllowPlain }

// Policy returns the installation rule for outgoing connections.
func (c *Client) Policy() *egress.Policy { return c.o.Policy }

func (c *Client) egressOptions() egress.Options {
	return egress.Options{Purpose: purpose, Policy: c.o.Policy, Ports: []uint16{389, 636}, Resolver: c.o.Resolver}
}

// CheckReachable applies the rules of internal/egress that need no network to
// the URL: the host name, the port and the installation allow-list. LDAP is not
// HTTP, so the URL is asked about as an https URL with the same host and port.
func (c *Client) CheckReachable(raw string) error {
	t, err := ParseURL(raw)
	if err != nil {
		return err
	}
	if err := egress.CheckURL("https://"+t.Address(), c.egressOptions()); err != nil {
		return invalid("url is not allowed: the host and the port have to be allowed for outgoing connections (the operator lists them in TUGRA_OUTBOUND_ALLOWED_HOSTS; port 389 and 636 are fine)")
	}
	return nil
}

func (c *Client) observe(err error) {
	if c.o.Observe == nil {
		return
	}
	if err == nil || IsCredentials(err) {
		c.o.Observe(purpose, "")
		return
	}
	class := egress.Class(ClassOf(err))
	switch class {
	case egress.BlockedAddress, egress.BlockedScheme, egress.TooLarge, egress.Timeout, egress.Unreachable, egress.BadResponse:
	default:
		class = egress.Unreachable
	}
	c.o.Observe(purpose, class)
}

// acquire takes one of the places that the tenant has at the server, or fails
// when none is free before ctx ends.
func (c *Client) acquire(ctx context.Context, tenant string, size int) (func(), error) {
	c.mu.Lock()
	g := c.gates[tenant]
	if g == nil || g.size != size {
		g = &gate{size: size, ch: make(chan struct{}, size)}
		c.gates[tenant] = g
	}
	c.mu.Unlock()
	select {
	case g.ch <- struct{}{}:
		return func() { <-g.ch }, nil
	case <-ctx.Done():
		return nil, failed(ClassBusy)
	}
}

// session is one connection that is bound as the service account.
type session struct {
	ctx      context.Context
	conn     *ldap.Conn
	deadline time.Time
	stop     func() bool
}

func (s *session) close() {
	s.stop()
	_ = s.conn.Close()
}

// infra turns the error of the connection or of the library into a class.
func (s *session) infra(err error, class string) error {
	if err == nil {
		return nil
	}
	if time.Now().After(s.deadline) || errors.Is(err, context.DeadlineExceeded) || errors.Is(s.ctx.Err(), context.DeadlineExceeded) {
		return &egress.Error{Class: egress.Timeout}
	}
	var e *Error
	var ee *egress.Error
	if errors.As(err, &e) || errors.As(err, &ee) {
		return err
	}
	return failed(class)
}

// open connects, secures the connection and binds as the service account.
func (c *Client) open(ctx context.Context, s Settings) (*session, error) {
	t, err := ParseURL(s.URL)
	if err != nil {
		return nil, failed(ClassSearch)
	}
	deadline := time.Now().Add(time.Duration(s.TimeoutSeconds) * time.Second)
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	raw, err := egress.NewDialer(c.egressOptions()).DialContext(dctx, "tcp", t.Address())
	if err != nil {
		if dctx.Err() != nil {
			return nil, &egress.Error{Class: egress.Timeout}
		}
		return nil, err
	}
	_ = raw.SetDeadline(deadline)

	cfg := &tls.Config{ServerName: t.Host, MinVersion: tls.VersionTLS12}
	if s.CACert != "" {
		pool, err := CAPool(s.CACert)
		if err != nil {
			_ = raw.Close()
			return nil, failed(ClassTLS)
		}
		cfg.RootCAs = pool
	}
	var conn *ldap.Conn
	if t.Scheme == "ldaps" {
		tc := tls.Client(raw, cfg)
		if err := tc.HandshakeContext(dctx); err != nil {
			_ = raw.Close()
			return nil, tlsError(err, deadline)
		}
		conn = ldap.NewConn(tc, true)
	} else {
		conn = ldap.NewConn(raw, false)
	}
	sess := &session{ctx: ctx, conn: conn, deadline: deadline}
	sess.stop = context.AfterFunc(ctx, func() { _ = conn.Close() })
	conn.SetTimeout(time.Until(deadline))
	conn.Start()
	if t.Scheme == "ldap" && !c.o.AllowPlain {
		if err := conn.StartTLS(cfg); err != nil {
			sess.close()
			return nil, tlsError(err, deadline)
		}
	}
	if err := conn.Bind(s.BindDN, s.BindPassword); err != nil {
		sess.close()
		return nil, sess.infra(err, ClassServiceBind)
	}
	return sess, nil
}

func tlsError(err error, deadline time.Time) error {
	if time.Now().After(deadline) || errors.Is(err, context.DeadlineExceeded) {
		return &egress.Error{Class: egress.Timeout}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &egress.Error{Class: egress.Timeout}
	}
	return failed(ClassTLS)
}

// validLogin is a login that is worth a search: it is only ever a value of a
// filter, but it is not text that a person would type if it is very long or has
// control characters.
func validLogin(login string) bool {
	return login != "" && len(login) <= MaxLogin && utf8.ValidString(login) && !strings.ContainsFunc(login, unicode.IsControl)
}

// search finds the one entry of the login.
func (s *session) search(set Settings, login string) (*ldap.Entry, error) {
	req := ldap.NewSearchRequest(set.UserBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, set.TimeoutSeconds, false,
		SearchFilter(set.UserFilter, set.GroupFilter, login),
		[]string{set.MailAttribute, set.NameAttribute, set.SubjectAttribute}, nil)
	res, err := s.conn.Search(req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			return nil, credentials(ClassAmbiguous)
		}
		return nil, s.infra(err, ClassSearch)
	}
	// Referrals are not followed: the library returns them as references, which
	// are not entries, and nothing here connects to a server that the answer names.
	switch len(res.Entries) {
	case 0:
		return nil, credentials(ClassNotFound)
	case 1:
		if res.Entries[0].DN == "" {
			return nil, credentials(ClassNotFound)
		}
		return res.Entries[0], nil
	}
	return nil, credentials(ClassAmbiguous)
}

// values returns the values of an attribute, whatever the case of its name.
func values(e *ldap.Entry, name string) [][]byte {
	for _, a := range e.Attributes {
		if strings.EqualFold(a.Name, name) {
			return a.ByteValues
		}
	}
	return nil
}

func text(b []byte) string {
	if !utf8.Valid(b) || strings.ContainsFunc(string(b), unicode.IsControl) {
		return ""
	}
	return strings.TrimSpace(string(b))
}

const hexDigits = "0123456789abcdef"

// subjectOf makes the subject from the value of the subject attribute: the text
// if it is text (entryUUID, uid), the hexadecimal of the bytes if it is binary
// (objectGUID of Active Directory).
func subjectOf(v []byte) string {
	if len(v) == 0 {
		return ""
	}
	if t := text(v); t != "" && t == string(v) {
		return t
	}
	out := make([]byte, 0, 2*len(v))
	for _, b := range v {
		out = append(out, hexDigits[b>>4], hexDigits[b&15])
	}
	return string(out)
}

func entryOf(e *ldap.Entry, set Settings) (Entry, error) {
	out := Entry{}
	subject := values(e, set.SubjectAttribute)
	if len(subject) != 1 {
		return Entry{}, credentials(ClassNoSubject)
	}
	if out.Subject = subjectOf(subject[0]); out.Subject == "" || len(out.Subject) > 255 {
		return Entry{}, credentials(ClassNoSubject)
	}
	if m := values(e, set.MailAttribute); len(m) > 0 {
		out.Email = text(m[0])
	}
	if n := values(e, set.NameAttribute); len(n) > 0 {
		out.Name = text(n[0])
	}
	return out, nil
}

// Authenticate looks the login up with the service account and binds as the
// entry that it finds, with the password. The password is used for that bind
// only. It returns an error for which IsCredentials is true when the server
// does not let the person in, and another one when it cannot be asked. An empty
// password never reaches a bind: LDAP servers treat a bind with a name and no
// password as an anonymous one, which succeeds.
func (c *Client) Authenticate(ctx context.Context, tenant string, set Settings, login, password string) (Entry, error) {
	entry, err := c.authenticate(ctx, tenant, set, login, password)
	c.observe(err)
	return entry, err
}

func (c *Client) authenticate(ctx context.Context, tenant string, set Settings, login, password string) (Entry, error) {
	if password == "" || len(password) > MaxPassword || !validLogin(login) {
		return Entry{}, credentials(ClassEmpty)
	}
	if set.TimeoutSeconds < 1 {
		set = set.Normalized()
	}
	actx, cancel := context.WithTimeout(ctx, time.Duration(set.TimeoutSeconds)*time.Second)
	defer cancel()
	release, err := c.acquire(actx, tenant, set.MaxConnections)
	if err != nil {
		return Entry{}, err
	}
	defer release()
	sess, err := c.open(actx, set)
	if err != nil {
		return Entry{}, err
	}
	defer sess.close()
	found, err := sess.search(set, login)
	if err != nil {
		return Entry{}, err
	}
	entry, err := entryOf(found, set)
	if err != nil {
		return Entry{}, err
	}
	if !set.DomainAllowed(entry.Email) {
		return Entry{}, credentials(ClassDomain)
	}
	if err := sess.conn.Bind(found.DN, password); err != nil {
		var le *ldap.Error
		if errors.As(err, &le) && le.ResultCode != ldap.ErrorNetwork {
			return Entry{}, credentials(ClassBadPassword)
		}
		return Entry{}, sess.infra(err, ClassSearch)
	}
	return entry, nil
}

// Test connects, binds as the service account and, if login is not empty,
// searches for it. It returns nil if all worked, an error of the class of what
// did not otherwise. It never binds as a person.
func (c *Client) Test(ctx context.Context, tenant string, set Settings, login string) error {
	err := c.test(ctx, tenant, set, login)
	c.observe(err)
	return err
}

func (c *Client) test(ctx context.Context, tenant string, set Settings, login string) error {
	actx, cancel := context.WithTimeout(ctx, time.Duration(set.TimeoutSeconds)*time.Second)
	defer cancel()
	release, err := c.acquire(actx, tenant, set.MaxConnections)
	if err != nil {
		return err
	}
	defer release()
	sess, err := c.open(actx, set)
	if err != nil {
		return err
	}
	defer sess.close()
	if login == "" {
		return nil
	}
	if !validLogin(login) {
		return credentials(ClassNotFound)
	}
	found, err := sess.search(set, login)
	if err != nil {
		return err
	}
	_, err = entryOf(found, set)
	return err
}
