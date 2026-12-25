package ldapauth_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ldapauth"
)

func valid() ldapauth.Settings {
	return ldapauth.Settings{
		URL: "ldaps://ldap.example.com", BindDN: "cn=svc,dc=example,dc=com", BindPassword: "secret",
		UserBase: "ou=people,dc=example,dc=com", UserFilter: "(&(objectClass=person)(mail={login}))",
	}.Normalized()
}

func TestSettingsValidation(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", ldapauth.MaxFilter+1)
	cases := map[string]func(*ldapauth.Settings){
		"url http":              func(s *ldapauth.Settings) { s.URL = "http://ldap.example.com" },
		"url user info":         func(s *ldapauth.Settings) { s.URL = "ldaps://user:pw@ldap.example.com" },
		"url path":              func(s *ldapauth.Settings) { s.URL = "ldaps://ldap.example.com/dc=example" },
		"url query":             func(s *ldapauth.Settings) { s.URL = "ldaps://ldap.example.com?x=1" },
		"url no host":           func(s *ldapauth.Settings) { s.URL = "ldaps://" },
		"url port 0":            func(s *ldapauth.Settings) { s.URL = "ldaps://ldap.example.com:0" },
		"url port big":          func(s *ldapauth.Settings) { s.URL = "ldaps://ldap.example.com:70000" },
		"url space":             func(s *ldapauth.Settings) { s.URL = "ldaps://ldap .example.com" },
		"bind dn empty":         func(s *ldapauth.Settings) { s.BindDN = "" },
		"bind dn not a dn":      func(s *ldapauth.Settings) { s.BindDN = "not a dn" },
		"base not a dn":         func(s *ldapauth.Settings) { s.UserBase = "people" },
		"password control":      func(s *ldapauth.Settings) { s.BindPassword = "a\x00b" },
		"filter no placeholder": func(s *ldapauth.Settings) { s.UserFilter = "(mail=*)" },
		"filter broken":         func(s *ldapauth.Settings) { s.UserFilter = "(mail={login}" },
		"filter long":           func(s *ldapauth.Settings) { s.UserFilter = "(mail={login})" + long },
		"group has placeholder": func(s *ldapauth.Settings) { s.GroupFilter = "(mail={login})" },
		"group broken":          func(s *ldapauth.Settings) { s.GroupFilter = "memberOf=x" },
		"attribute bad":         func(s *ldapauth.Settings) { s.MailAttribute = "ma il" },
		"timeout zero":          func(s *ldapauth.Settings) { s.TimeoutSeconds = -1 },
		"timeout big":           func(s *ldapauth.Settings) { s.TimeoutSeconds = 31 },
		"connections big":       func(s *ldapauth.Settings) { s.MaxConnections = 21 },
		"ca not pem":            func(s *ldapauth.Settings) { s.CACert = "not a certificate" },
		"ca key": func(s *ldapauth.Settings) {
			s.CACert = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
		},
		"link needs domains": func(s *ldapauth.Settings) { s.LinkByEmail = true },
		"domain bad":         func(s *ldapauth.Settings) { s.AllowedDomains = []string{"Example.com"} },
		"domain twice":       func(s *ldapauth.Settings) { s.AllowedDomains = []string{"example.com", "example.com"} },
		"role bad":           func(s *ldapauth.Settings) { s.DefaultRoles = []string{"Not A Role"} },
	}
	for name, edit := range cases {
		s := valid()
		edit(&s)
		if err := s.Validate(); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	// What is accepted.
	for _, url := range []string{"ldap://ldap.example.com", "ldap://10.0.0.5:3268", "ldaps://[::1]:636/", "LDAPS://LDAP.EXAMPLE.COM"} {
		s := valid()
		s.URL = url
		if err := s.Validate(); err != nil && !strings.HasPrefix(url, "LDAPS") {
			t.Errorf("%s: %v", url, err)
		}
	}
	s := valid()
	s.GroupFilter = "(memberOf=cn=tugra,ou=groups,dc=example,dc=com)"
	s.UserFilter = "(&(objectClass=user)(sAMAccountName={login}))"
	s.SubjectAttribute = "objectGUID"
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestErrorsRepeatNoSecret(t *testing.T) {
	s := valid()
	s.BindPassword = "super-secret\x00"
	err := s.Validate()
	if err == nil || strings.Contains(err.Error(), "super-secret") {
		t.Fatalf("%v", err)
	}
}

func TestParseURLDefaultsThePort(t *testing.T) {
	for url, want := range map[string]string{"ldaps://h.example": "h.example:636", "ldap://h.example": "h.example:389", "ldap://H.Example:3268": "h.example:3268"} {
		got, err := ldapauth.ParseURL(url)
		if err != nil || got.Address() != want {
			t.Errorf("%s: %v %v", url, got, err)
		}
	}
}

func TestUserFilterEscapesTheLoginOnce(t *testing.T) {
	got := ldapauth.UserFilter("(|(mail={login})(userPrincipalName={email}))", "a*b{login}(c)")
	want := `(|(mail=a\2ab{login}\28c\29)(userPrincipalName=a\2ab{login}\28c\29))`
	if got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	if ldapauth.SearchFilter("(uid={login})", "", "x") != "(uid=x)" || ldapauth.SearchFilter("(uid={login})", "(a=b)", "x") != "(&(uid=x)(a=b))" {
		t.Fatal("search filter")
	}
}

func TestDomainAllowed(t *testing.T) {
	s := ldapauth.Settings{}
	if !s.DomainAllowed("") || !s.DomainAllowed("x@anything") {
		t.Fatal("no limit")
	}
	s.AllowedDomains = []string{"example.com"}
	for email, want := range map[string]bool{"a@example.com": true, "a@EXAMPLE.com": true, "a@sub.example.com": false, "a@evilexample.com": false, "example.com": false, "": false, "@example.com": false} {
		if s.DomainAllowed(email) != want {
			t.Errorf("%q: want %v", email, want)
		}
	}
}
