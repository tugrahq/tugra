// Package ldaptest is a small LDAP server for tests: simple binds, subtree
// searches with the usual filters, StartTLS and LDAPS. It records every bind and
// every search, so that a test can say what Tugra sent. It is not a directory:
// it knows what the test adds to it.
//
// A real OpenLDAP server is used by TestOpenLDAP in internal/ldapauth when
// TUGRA_TEST_OPENLDAP is set (see that test).
package ldaptest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// startTLSOID is the name of the StartTLS extended operation (RFC 4511).
const startTLSOID = "1.3.6.1.4.1.1466.20037"

// How the server secures its connections.
const (
	// Plain: ldap:// without StartTLS offered.
	Plain = iota
	// StartTLS: ldap:// with the StartTLS operation.
	StartTLS
	// LDAPS: ldaps://.
	LDAPS
)

// Entry is an entry of the directory.
type Entry struct {
	DN    string
	Attrs map[string][][]byte
}

// Bind is one bind request that the server received.
type Bind struct {
	DN string
	// EmptyPassword says that the request had no password: an anonymous bind,
	// which every real server accepts.
	EmptyPassword bool
	// OK says that the server accepted it.
	OK bool
}

// Search is one search request that the server received.
type Search struct {
	Base, Filter string
	SizeLimit    int
	Attributes   []string
}

// Server is a running fake server.
type Server struct {
	t        *testing.T
	ln       net.Listener
	mode     int
	tlsCfg   *tls.Config
	caPEM    string
	mu       sync.Mutex
	entries  []Entry
	passwd   map[string]string
	binds    []Bind
	searches []Search
	conns    int
	delay    time.Duration
	hang     bool
	referral bool
	tlsOps   int
}

// New starts a server in the given mode. It stops when the test ends.
func New(t *testing.T, mode int) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{t: t, ln: ln, mode: mode, passwd: map[string]string{}}
	s.tlsCfg, s.caPEM = certificate(t)
	t.Cleanup(func() { _ = ln.Close() })
	go s.accept()
	return s
}

// URL is the address to give to Tugra.
func (s *Server) URL() string {
	scheme := "ldap"
	if s.mode == LDAPS {
		scheme = "ldaps"
	}
	return scheme + "://" + s.ln.Addr().String()
}

// Addr is host:port.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// CA is the PEM of the authority that signed the certificate of the server.
func (s *Server) CA() string { return s.caPEM }

// UseCertificateOf makes the server present a certificate that another server
// made, which the CA of this one does not vouch for.
func (s *Server) UseCertificateOf(other *Server) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tlsCfg = other.tlsConfig()
}

func (s *Server) tlsConfig() *tls.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tlsCfg
}

// Add adds an entry that can bind with password (empty: it cannot).
func (s *Server) Add(dn, password string, attrs map[string][]string) {
	e := Entry{DN: dn, Attrs: map[string][][]byte{}}
	for k, vs := range attrs {
		for _, v := range vs {
			e.Attrs[k] = append(e.Attrs[k], []byte(v))
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, e)
	if password != "" {
		s.passwd[strings.ToLower(dn)] = password
	}
}

// AddBinary adds a value that is not text to the last entry added.
func (s *Server) AddBinary(attr string, value []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := &s.entries[len(s.entries)-1]
	e.Attrs[attr] = append(e.Attrs[attr], value)
}

// SetPassword changes the password of the entry.
func (s *Server) SetPassword(dn, password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.passwd[strings.ToLower(dn)] = password
}

// Remove deletes the entry, so that the person is gone from the directory.
func (s *Server) Remove(dn string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, e := range s.entries {
		if strings.EqualFold(e.DN, dn) {
			s.entries = append(s.entries[:i], s.entries[i+1:]...)
			return
		}
	}
}

// Delay makes every search answer after d.
func (s *Server) Delay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = d
}

// Hang makes the server accept connections and never answer.
func (s *Server) Hang() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hang = true
}

// Referral makes every search answer with a referral to another server, and no
// entry, as a server does that does not hold the base.
func (s *Server) Referral() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.referral = true
}

// Binds returns the binds received so far.
func (s *Server) Binds() []Bind {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Bind(nil), s.binds...)
}

// Searches returns the searches received so far.
func (s *Server) Searches() []Search {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Search(nil), s.searches...)
}

// Connections is how many connections were accepted.
func (s *Server) Connections() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

// StartTLSCount is how many StartTLS operations were made.
func (s *Server) StartTLSCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tlsOps
}

func (s *Server) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns++
		s.mu.Unlock()
		go s.serve(c)
	}
}

func (s *Server) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	if s.mode == LDAPS {
		c = tls.Server(c, s.tlsConfig())
	}
	s.mu.Lock()
	hang := s.hang
	s.mu.Unlock()
	if hang {
		_, _ = io.Copy(io.Discard, c)
		return
	}
	for {
		p, err := ber.ReadPacket(c)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id, _ := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			s.bind(c, id, op)
		case ldap.ApplicationSearchRequest:
			s.search(c, id, op)
		case ldap.ApplicationExtendedRequest:
			if !s.extended(&c, id, op) {
				return
			}
		case ldap.ApplicationUnbindRequest:
			return
		default:
			write(c, id, result(ldap.ApplicationExtendedResponse, ldap.LDAPResultProtocolError, "unsupported"))
		}
	}
}

func (s *Server) extended(c *net.Conn, id int64, op *ber.Packet) bool {
	oid := ""
	if len(op.Children) > 0 {
		oid = op.Children[0].Data.String()
	}
	if oid != startTLSOID || s.mode != StartTLS {
		write(*c, id, result(ldap.ApplicationExtendedResponse, ldap.LDAPResultProtocolError, "unsupported"))
		return true
	}
	write(*c, id, result(ldap.ApplicationExtendedResponse, ldap.LDAPResultSuccess, ""))
	s.mu.Lock()
	s.tlsOps++
	s.mu.Unlock()
	tc := tls.Server(*c, s.tlsConfig())
	if err := tc.Handshake(); err != nil {
		return false
	}
	*c = tc
	return true
}

func (s *Server) bind(c net.Conn, id int64, op *ber.Packet) {
	dn, _ := op.Children[1].Value.(string)
	password := op.Children[2].Data.String()
	s.mu.Lock()
	want, known := s.passwd[strings.ToLower(dn)]
	ok := password == "" || (known && want == password)
	s.binds = append(s.binds, Bind{DN: dn, EmptyPassword: password == "", OK: ok})
	s.mu.Unlock()
	code := int64(ldap.LDAPResultSuccess)
	if !ok {
		code = ldap.LDAPResultInvalidCredentials
	}
	write(c, id, result(ldap.ApplicationBindResponse, code, ""))
}

func (s *Server) search(c net.Conn, id int64, op *ber.Packet) {
	base, _ := op.Children[0].Value.(string)
	limit, _ := op.Children[3].Value.(int64)
	filter := op.Children[6]
	var attrs []string
	for _, a := range op.Children[7].Children {
		name, _ := a.Value.(string)
		attrs = append(attrs, name)
	}
	text, _ := ldap.DecompileFilter(filter)
	s.mu.Lock()
	s.searches = append(s.searches, Search{Base: base, Filter: text, SizeLimit: int(limit), Attributes: attrs})
	delay, referral := s.delay, s.referral
	var found []Entry
	for _, e := range s.entries {
		if strings.HasSuffix(strings.ToLower(e.DN), strings.ToLower(base)) && match(filter, e) {
			found = append(found, e)
		}
	}
	s.mu.Unlock()
	time.Sleep(delay)
	if referral {
		ref := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultReference, nil, "reference")
		ref.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "ldap://other.example.com/"+base, "uri"))
		write(c, id, ref)
		write(c, id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess, ""))
		return
	}
	code := int64(ldap.LDAPResultSuccess)
	if limit > 0 && int64(len(found)) > limit {
		found, code = found[:limit], ldap.LDAPResultSizeLimitExceeded
	}
	for _, e := range found {
		write(c, id, entryPacket(e, attrs))
	}
	write(c, id, result(ldap.ApplicationSearchResultDone, code, ""))
}

func entryPacket(e Entry, want []string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "entry")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "dn"))
	attrs := ber.NewSequence("attributes")
	for _, w := range want {
		for name, values := range e.Attrs {
			if !strings.EqualFold(name, w) {
				continue
			}
			attr := ber.NewSequence("attribute")
			attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "type"))
			set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
			for _, v := range values {
				set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(v), "value"))
			}
			attr.AppendChild(set)
			attrs.AppendChild(attr)
		}
	}
	op.AppendChild(attrs)
	return op
}

func result(tag ber.Tag, code int64, message string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, message, "message"))
	return op
}

func write(c net.Conn, id int64, op *ber.Packet) {
	p := ber.NewSequence("message")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	p.AppendChild(op)
	_, _ = c.Write(p.Bytes())
}

// match evaluates the filter of a search request against an entry. It knows
// and, or, not, equality, presence and substrings, which is what the tests send.
func match(f *ber.Packet, e Entry) bool {
	values := func(attr string) [][]byte {
		for name, v := range e.Attrs {
			if strings.EqualFold(name, attr) {
				return v
			}
		}
		return nil
	}
	switch f.Tag {
	case ldap.FilterAnd:
		for _, c := range f.Children {
			if !match(c, e) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, c := range f.Children {
			if match(c, e) {
				return true
			}
		}
		return false
	case ldap.FilterNot:
		return len(f.Children) == 1 && !match(f.Children[0], e)
	case ldap.FilterEqualityMatch:
		attr, _ := f.Children[0].Value.(string)
		want, _ := f.Children[1].Value.(string)
		for _, v := range values(attr) {
			if strings.EqualFold(string(v), want) {
				return true
			}
		}
		return false
	case ldap.FilterPresent:
		return len(values(f.Data.String())) > 0
	case ldap.FilterSubstrings:
		attr, _ := f.Children[0].Value.(string)
		for _, v := range values(attr) {
			if substrings(strings.ToLower(string(v)), f.Children[1]) {
				return true
			}
		}
		return false
	}
	return false
}

func substrings(v string, parts *ber.Packet) bool {
	for _, p := range parts.Children {
		part := strings.ToLower(p.Data.String())
		switch p.Tag {
		case ldap.FilterSubstringsInitial:
			if !strings.HasPrefix(v, part) {
				return false
			}
			v = v[len(part):]
		case ldap.FilterSubstringsAny:
			i := strings.Index(v, part)
			if i < 0 {
				return false
			}
			v = v[i+len(part):]
		case ldap.FilterSubstringsFinal:
			if !strings.HasSuffix(v, part) {
				return false
			}
		}
	}
	return true
}

// certificate makes an authority and a server certificate for 127.0.0.1 and
// localhost, and returns the TLS configuration of the server and the PEM of the
// authority.
func certificate(t *testing.T) (*tls.Config, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ldaptest CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	return cfg, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}
