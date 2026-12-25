package ldapauth_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/ldapauth"
	"github.com/tugrahq/tugra/internal/ldapauth/ldaptest"
)

const (
	baseDN  = "ou=people,dc=example,dc=com"
	svcDN   = "cn=svc,dc=example,dc=com"
	svcPass = "service-secret"
	aliceDN = "uid=alice," + baseDN
)

// directoryOf fills the fake server with a service account and three people:
// alice (in the group tugra), bob (not in it), and two entries with one address.
func directoryOf(s *ldaptest.Server) {
	s.Add(svcDN, svcPass, nil)
	s.Add(aliceDN, "alice-pass", map[string][]string{
		"mail": {"alice@example.com"}, "displayName": {"Alice A"}, "entryUUID": {"11111111-1111-1111-1111-111111111111"},
		"uid": {"alice"}, "objectClass": {"person"}, "memberOf": {"cn=tugra,ou=groups,dc=example,dc=com"},
	})
	s.Add("uid=bob,"+baseDN, "bob-pass", map[string][]string{
		"mail": {"bob@example.com"}, "displayName": {"Bob B"}, "entryUUID": {"22222222-2222-2222-2222-222222222222"},
		"uid": {"bob"}, "objectClass": {"person"},
	})
	for _, n := range []string{"c1", "c2"} {
		s.Add("uid="+n+","+baseDN, "carol-pass", map[string][]string{
			"mail": {"carol@example.com"}, "entryUUID": {"33333333-3333-3333-3333-33333333333" + n[1:]}, "uid": {n}, "objectClass": {"person"},
		})
	}
}

func settingsOf(s *ldaptest.Server) ldapauth.Settings {
	return ldapauth.Settings{
		Enabled: true, URL: s.URL(), CACert: s.CA(), BindDN: svcDN, BindPassword: svcPass,
		UserBase: baseDN, UserFilter: "(&(objectClass=person)(mail={login}))",
	}.Normalized()
}

func clientOf(plain bool) (*ldapauth.Client, *observed) {
	policy, _ := egress.ParsePolicy(nil, true)
	o := &observed{}
	return ldapauth.NewClient(ldapauth.Options{Policy: policy, AllowPlain: plain, Observe: o.observe}), o
}

type observed struct {
	mu      sync.Mutex
	classes []egress.Class
}

func (o *observed) observe(_ string, c egress.Class) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.classes = append(o.classes, c)
}

func (o *observed) last() egress.Class {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.classes) == 0 {
		return "none"
	}
	return o.classes[len(o.classes)-1]
}

func userBinds(s *ldaptest.Server) []ldaptest.Bind {
	var out []ldaptest.Bind
	for _, b := range s.Binds() {
		if b.DN != svcDN {
			out = append(out, b)
		}
	}
	return out
}

func wantClass(t *testing.T, err error, class string, credentials bool) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want class %s", class)
	}
	if got := ldapauth.ClassOf(err); got != class {
		t.Fatalf("class %s (%v), want %s", got, err, class)
	}
	if ldapauth.IsCredentials(err) != credentials {
		t.Fatalf("IsCredentials of %v = %v, want %v", err, !credentials, credentials)
	}
}

func TestSignInOverEveryTransport(t *testing.T) {
	for name, mode := range map[string]int{"ldaps": ldaptest.LDAPS, "starttls": ldaptest.StartTLS} {
		t.Run(name, func(t *testing.T) {
			s := ldaptest.New(t, mode)
			directoryOf(s)
			c, obs := clientOf(false)
			entry, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "alice-pass")
			if err != nil {
				t.Fatal(err)
			}
			if entry.Subject != "11111111-1111-1111-1111-111111111111" || entry.Email != "alice@example.com" || entry.Name != "Alice A" {
				t.Fatalf("entry %+v", entry)
			}
			binds := s.Binds()
			if len(binds) != 2 || binds[0].DN != svcDN || binds[1].DN != aliceDN || !binds[1].OK {
				t.Fatalf("binds %+v: the service account searches, then the person binds", binds)
			}
			if mode == ldaptest.StartTLS && s.StartTLSCount() != 1 {
				t.Fatalf("StartTLS was made %d times, want once, before the first bind", s.StartTLSCount())
			}
			if obs.last() != "" {
				t.Fatalf("observed class %q for a sign-in that worked", obs.last())
			}
		})
	}
}

func TestPlainLDAPNeedsTheInstallationFlag(t *testing.T) {
	s := ldaptest.New(t, ldaptest.Plain)
	directoryOf(s)
	c, _ := clientOf(false)
	_, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassTLS, false)
	if len(s.Binds()) != 0 {
		t.Fatalf("a bind was sent over a connection without TLS: %+v", s.Binds())
	}
	// With the flag the same server works, over plain text, for tests.
	c, _ = clientOf(true)
	if _, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "alice-pass"); err != nil {
		t.Fatal(err)
	}
}

func TestTLSIsVerified(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, _ := clientOf(false)

	// The system roots do not know the authority of the test.
	set := settingsOf(s)
	set.CACert = ""
	_, err := c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassTLS, false)

	// Another authority's certificate is not the one that the setting names.
	other := ldaptest.New(t, ldaptest.LDAPS)
	set = settingsOf(s)
	set.CACert = other.CA()
	_, err = c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassTLS, false)

	// A server that presents a certificate of another authority fails the same way.
	s.UseCertificateOf(other)
	_, err = c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassTLS, false)
	if len(s.Binds()) != 0 {
		t.Fatalf("a bind went to a server whose certificate was not trusted: %+v", s.Binds())
	}
}

func TestEmptyPasswordNeverReachesTheServer(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, _ := clientOf(false)
	for _, password := range []string{"", strings.Repeat("x", ldapauth.MaxPassword+1)} {
		_, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", password)
		wantClass(t, err, ldapauth.ClassEmpty, true)
	}
	if s.Connections() != 0 {
		t.Fatalf("%d connections for a sign-in without a password", s.Connections())
	}
	// The server would have accepted the anonymous bind: that is the trap.
	if _, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "alice-pass"); err != nil {
		t.Fatal(err)
	}
	for _, b := range s.Binds() {
		if b.EmptyPassword {
			t.Fatalf("an empty password was sent: %+v", b)
		}
	}
}

func TestWrongPasswordAndUnknownPerson(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, obs := clientOf(false)
	_, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "wrong")
	wantClass(t, err, ldapauth.ClassBadPassword, true)
	_, err = c.Authenticate(context.Background(), "t1", settingsOf(s), "nobody@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassNotFound, true)
	if obs.last() != "" {
		t.Fatalf("a wrong password counts as a failed connection: %q", obs.last())
	}
	// Nobody was bound as a person for the login of nobody.
	for _, b := range userBinds(s) {
		if b.DN != aliceDN {
			t.Fatalf("bound as %s", b.DN)
		}
	}
}

func TestFilterInjection(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, _ := clientOf(false)
	set := settingsOf(s)
	for _, login := range []string{
		"*", "alice*", "*)(uid=*", "alice@example.com)(|(uid=*", `alice@example.com\`, "alice@example.com)(&", "\x00", "*)(objectClass=*))(&(mail=*",
	} {
		_, err := c.Authenticate(context.Background(), "t1", set, login, "alice-pass")
		if err == nil {
			t.Fatalf("login %q signed in", login)
		}
		if !ldapauth.IsCredentials(err) {
			t.Fatalf("login %q: %v", login, err)
		}
	}
	for _, search := range s.Searches() {
		// Every filter that was sent is the template with an escaped value: it has
		// the shape of the template, with no condition of the login in it.
		if strings.Count(search.Filter, "(") != 3 || !strings.HasPrefix(search.Filter, "(&(objectClass=person)(mail=") {
			t.Fatalf("the filter has another shape than the template: %s", search.Filter)
		}
	}
	if got := ldapauth.UserFilter("(&(objectClass=person)(mail={login}))", "*)(uid=*"); got != `(&(objectClass=person)(mail=\2a\29\28uid=\2a))` {
		t.Fatalf("escaped filter %s", got)
	}
	for _, b := range userBinds(s) {
		t.Fatalf("a person was bound after an injection: %+v", b)
	}
}

func TestSearchMustFindExactlyOneEntry(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, _ := clientOf(false)
	_, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "carol@example.com", "carol-pass")
	wantClass(t, err, ldapauth.ClassAmbiguous, true)
	if len(userBinds(s)) != 0 {
		t.Fatal("a person was bound although two entries matched")
	}
	if got := s.Searches(); len(got) != 1 || got[0].SizeLimit != 2 {
		t.Fatalf("searches %+v: the size limit is 2, enough to see a second entry", got)
	}
}

func TestGroupFilterMustMatchToo(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, _ := clientOf(false)
	set := settingsOf(s)
	set.GroupFilter = "(memberOf=cn=tugra,ou=groups,dc=example,dc=com)"
	if _, err := c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass"); err != nil {
		t.Fatal(err)
	}
	_, err := c.Authenticate(context.Background(), "t1", set, "bob@example.com", "bob-pass")
	wantClass(t, err, ldapauth.ClassNotFound, true)
	if got := s.Searches()[1].Filter; got != "(&(&(objectClass=person)(mail=bob@example.com))(memberOf=cn=tugra,ou=groups,dc=example,dc=com))" {
		t.Fatalf("filter %s", got)
	}
}

func TestReferralsAreNotFollowed(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	s.Referral()
	c, _ := clientOf(false)
	_, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassNotFound, true)
	if s.Connections() != 1 {
		t.Fatalf("%d connections: a referral was followed", s.Connections())
	}
}

func TestTimeouts(t *testing.T) {
	for name, setup := range map[string]func(*ldaptest.Server){
		"slow search": func(s *ldaptest.Server) { s.Delay(5 * time.Second) },
		"no answer":   func(s *ldaptest.Server) { s.Hang() },
	} {
		t.Run(name, func(t *testing.T) {
			s := ldaptest.New(t, ldaptest.LDAPS)
			directoryOf(s)
			setup(s)
			c, obs := clientOf(false)
			set := settingsOf(s)
			set.TimeoutSeconds = 1
			start := time.Now()
			_, err := c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass")
			wantClass(t, err, string(egress.Timeout), false)
			if took := time.Since(start); took > 3*time.Second {
				t.Fatalf("took %v with a timeout of 1 second", took)
			}
			if obs.last() != egress.Timeout {
				t.Fatalf("observed %q", obs.last())
			}
		})
	}
}

func TestUnreachableAndBlocked(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	// No exception: a loopback address is not a place Tugra connects to.
	c := ldapauth.NewClient(ldapauth.Options{})
	_, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "alice-pass")
	wantClass(t, err, string(egress.BlockedAddress), false)
	if s.Connections() != 0 {
		t.Fatal("connected to a loopback address without an exception")
	}
	// With the allow-list entry of the operator it works.
	policy, err := egress.ParsePolicy([]string{s.Addr()}, false)
	if err != nil {
		t.Fatal(err)
	}
	c = ldapauth.NewClient(ldapauth.Options{Policy: policy})
	if _, err := c.Authenticate(context.Background(), "t1", settingsOf(s), "alice@example.com", "alice-pass"); err != nil {
		t.Fatal(err)
	}
}

func TestDomainLimit(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, _ := clientOf(false)
	set := settingsOf(s)
	set.AllowedDomains = []string{"corp.example"}
	_, err := c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassDomain, true)
	if len(userBinds(s)) != 0 {
		t.Fatal("a person of another domain was bound")
	}
	set.AllowedDomains = []string{"example.com"}
	if _, err := c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass"); err != nil {
		t.Fatal(err)
	}
}

func TestSubjectOfBinaryValueIsHex(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	s.Add(svcDN, svcPass, nil)
	s.Add(aliceDN, "alice-pass", map[string][]string{"mail": {"alice@example.com"}, "uid": {"alice"}, "objectClass": {"person"}})
	s.AddBinary("objectGUID", []byte{0x00, 0xff, 0x10, 0x80})
	c, _ := clientOf(false)
	set := settingsOf(s)
	set.SubjectAttribute = "objectGUID"
	entry, err := c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass")
	if err != nil {
		t.Fatal(err)
	}
	if entry.Subject != "00ff1080" {
		t.Fatalf("subject %q", entry.Subject)
	}
	// An entry without the attribute has no stable identity, so nobody is let in.
	set.SubjectAttribute = "employeeNumber"
	_, err = c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassNoSubject, true)
}

func TestServiceAccountPasswordWrong(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, obs := clientOf(false)
	set := settingsOf(s)
	set.BindPassword = "not-the-password"
	_, err := c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass")
	wantClass(t, err, ldapauth.ClassServiceBind, false)
	if obs.last() == "" {
		t.Fatal("a service account that cannot bind is a failure of the connection, not of the person")
	}
}

func TestTestMethod(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	c, _ := clientOf(false)
	set := settingsOf(s)
	if err := c.Test(context.Background(), "t1", set, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.Test(context.Background(), "t1", set, "alice@example.com"); err != nil {
		t.Fatal(err)
	}
	wantClass(t, c.Test(context.Background(), "t1", set, "nobody@example.com"), ldapauth.ClassNotFound, true)
	wantClass(t, c.Test(context.Background(), "t1", set, "carol@example.com"), ldapauth.ClassAmbiguous, true)
	for _, b := range userBinds(s) {
		t.Fatalf("the test bound as a person: %+v", b)
	}
	set.BindPassword = "x"
	wantClass(t, c.Test(context.Background(), "t1", set, ""), ldapauth.ClassServiceBind, false)
}

func TestConnectionsPerTenantAreLimited(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	s.Delay(400 * time.Millisecond)
	c, _ := clientOf(false)
	set := settingsOf(s)
	set.MaxConnections = 1
	set.TimeoutSeconds = 1

	var wg sync.WaitGroup
	results := make([]error, 3)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, results[i] = c.Authenticate(context.Background(), "t1", set, "alice@example.com", "alice-pass")
		}()
	}
	wg.Wait()
	ok, busy := 0, 0
	for _, err := range results {
		switch {
		case err == nil:
			ok++
		case ldapauth.ClassOf(err) == ldapauth.ClassBusy || ldapauth.ClassOf(err) == string(egress.Timeout):
			busy++
		}
	}
	// One place and 400 ms per sign-in, one second to wait: two get through, the third waits too long.
	if ok < 1 || ok+busy != 3 || busy < 1 {
		t.Fatalf("ok %d busy %d: %v", ok, busy, results)
	}
	// Another tenant has its own places.
	set.MaxConnections = 5
	if _, err := c.Authenticate(context.Background(), "t2", set, "alice@example.com", "alice-pass"); err != nil {
		t.Fatal(err)
	}
}

func TestCancelledContextStopsTheSignIn(t *testing.T) {
	s := ldaptest.New(t, ldaptest.LDAPS)
	directoryOf(s)
	s.Delay(3 * time.Second)
	c, _ := clientOf(false)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	if _, err := c.Authenticate(ctx, "t1", settingsOf(s), "alice@example.com", "alice-pass"); err == nil {
		t.Fatal("signed in")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("took %v after the context was cancelled", time.Since(start))
	}
}
