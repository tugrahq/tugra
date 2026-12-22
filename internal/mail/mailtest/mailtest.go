// Package mailtest is an SMTP server inside the test process, with TLS and a
// certificate of its own.
package mailtest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Host is a name that the certificate of the server is made for, besides
// 127.0.0.1.
const Host = "smtp.tugra.test"

// Message is one message the server accepted.
type Message struct {
	From, To, Data string
}

// Server is a running SMTP server.
type Server struct {
	Port  int
	Roots *x509.CertPool
	// CertPEM is the certificate of the server in PEM form, for a program in
	// another process that is told to trust it (SSL_CERT_FILE).
	CertPEM []byte
	// Options change how the server behaves. Set them before the first
	// connection.
	Options Options

	mu          sync.Mutex
	messages    []Message
	logins      []string
	connections int
}

// Options say how a server behaves.
type Options struct {
	// Implicit starts TLS at once, otherwise the server offers STARTTLS.
	Implicit bool
	// NoSTARTTLS hides STARTTLS.
	NoSTARTTLS bool
	// Password is the one AUTH PLAIN accepts, empty if there is no AUTH.
	Password string
	// Reject answers every recipient with an error that has this text.
	Reject string
	// Padding is how many bytes of continuation lines come before the greeting,
	// and SecurePadding before the answer to EHLO under TLS.
	Padding, SecurePadding int
}

// Start runs a server until the test ends.
func Start(t testing.TB, options Options) *Server {
	t.Helper()
	cert, roots := certificate(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Port: l.Addr().(*net.TCPAddr).Port, Roots: roots, Options: options,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.connections++
			s.mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				s.serve(conn, config)
			}()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); wg.Wait() })
	return s
}

// Messages returns what the server accepted.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Message(nil), s.messages...)
}

// Logins returns "user:password" of every AUTH.
func (s *Server) Logins() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.logins...)
}

// Connections returns how many connections were made.
func (s *Server) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.connections
}

// session is one connection.
type session struct {
	server  *Server
	conn    net.Conn
	config  *tls.Config
	in      *bufio.Reader
	secure  bool
	message Message
}

func (s *Server) serve(conn net.Conn, config *tls.Config) {
	c := &session{server: s, conn: conn, config: config}
	if s.Options.Implicit {
		c.upgrade()
	}
	defer func() { _ = c.conn.Close() }()
	c.in = bufio.NewReader(c.conn)
	c.pad("220-", s.Options.Padding)
	c.say("220 test ESMTP")
	for {
		line, err := c.in.ReadString('\n')
		if err != nil {
			return
		}
		verb, rest, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
		if !c.answer(strings.ToUpper(verb), rest) {
			return
		}
	}
}

func (c *session) say(line string) { _, _ = c.conn.Write([]byte(line + "\r\n")) }

// pad says n bytes of lines that a reply goes on after.
func (c *session) pad(prefix string, n int) {
	line := prefix + strings.Repeat("x", 500)
	for ; n > 0; n -= len(line) {
		c.say(line)
	}
}

func (c *session) upgrade() {
	c.conn = tls.Server(c.conn, c.config)
	c.in, c.secure = bufio.NewReader(c.conn), true
}

// answer handles one command and says whether the session goes on.
func (c *session) answer(verb, rest string) bool {
	options := c.server.Options
	switch verb {
	case "EHLO", "HELO":
		c.greet()
	case "STARTTLS":
		c.say("220 go ahead")
		c.upgrade()
	case "AUTH":
		c.auth(rest)
	case "MAIL":
		c.message = Message{From: angle(rest)}
		c.say("250 ok")
	case "RCPT":
		if options.Reject != "" {
			c.say("550 " + options.Reject)
			break
		}
		c.message.To = angle(rest)
		c.say("250 ok")
	case "DATA":
		return c.data()
	case "QUIT":
		c.say("221 bye")
		return false
	default:
		c.say("502 unknown")
	}
	return true
}

func (c *session) greet() {
	if c.secure {
		c.pad("250-", c.server.Options.SecurePadding)
	}
	c.say("250-test")
	if !c.secure && !c.server.Options.NoSTARTTLS {
		c.say("250-STARTTLS")
	}
	if c.secure && c.server.Options.Password != "" {
		c.say("250-AUTH PLAIN")
	}
	c.say("250 8BITMIME")
}

func (c *session) auth(rest string) {
	_, encoded, _ := strings.Cut(rest, " ")
	raw, _ := base64.StdEncoding.DecodeString(encoded)
	parts := strings.Split(string(raw), "\x00")
	if len(parts) != 3 || parts[2] != c.server.Options.Password {
		c.say("535 wrong " + encoded)
		return
	}
	c.server.mu.Lock()
	defer c.server.mu.Unlock()
	c.server.logins = append(c.server.logins, parts[1]+":"+parts[2])
	c.say("235 welcome")
}

func (c *session) data() bool {
	c.say("354 go")
	var data strings.Builder
	for {
		part, err := c.in.ReadString('\n')
		if err != nil {
			return false
		}
		if part == ".\r\n" {
			break
		}
		data.WriteString(strings.TrimPrefix(part, "."))
	}
	c.message.Data = data.String()
	c.server.mu.Lock()
	defer c.server.mu.Unlock()
	c.server.messages = append(c.server.messages, c.message)
	c.say("250 queued")
	return true
}

func angle(s string) string {
	_, s, _ = strings.Cut(s, "<")
	s, _, _ = strings.Cut(s, ">")
	return s
}

func certificate(t testing.TB) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: Host},
		DNSNames: []string{Host}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}
