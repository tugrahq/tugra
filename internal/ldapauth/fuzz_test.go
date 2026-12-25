package ldapauth_test

import (
	"strings"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/tugrahq/tugra/internal/ldapauth"
)

// Whatever a person types as a login, the filter that is built from an accepted
// template is a filter that parses, and it has as many conditions as the
// template: the login cannot add one or end one.
func FuzzUserFilter(f *testing.F) {
	for _, s := range []string{"alice", "*", "*)(uid=*", `a\`, "a)(|(b=*", "\x00", "a b", "{login}", "é", "))((", "(&(a=b))"} {
		f.Add("(&(objectClass=person)(mail={login}))", s)
		f.Add("(|(mail={login})(uid={email}))", s)
	}
	f.Add("(uid={login})(x={login})", "a")
	f.Fuzz(func(t *testing.T, template, login string) {
		if ldapauth.CheckUserFilter(template) != nil {
			return
		}
		filter := ldapauth.UserFilter(template, login)
		compiled, err := ldap.CompileFilter(filter)
		if err != nil {
			t.Fatalf("template %q login %q gives %q which does not parse: %v", template, login, filter, err)
		}
		// The template with a harmless login has the same shape.
		base, err := ldap.CompileFilter(ldapauth.UserFilter(template, "x"))
		if err != nil {
			t.Fatal(err)
		}
		if count(compiled) != count(base) {
			t.Fatalf("template %q login %q changed the structure of the filter: %q", template, login, filter)
		}
	})
}

// count is the number of elements of a compiled filter: its conditions and
// operators.
func count(p *ber.Packet) int {
	n := 1
	for _, c := range p.Children {
		n += count(c)
	}
	return n
}

func FuzzParseURL(f *testing.F) {
	for _, s := range []string{"ldaps://ldap.example.com", "ldap://h:389", "ldap://h/dc=x", "ldaps://u:p@h", "ldaps://[::1]:636", "http://h", "ldaps://h:99999", "", "ldap://h#f"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		target, err := ldapauth.ParseURL(s)
		if err != nil {
			return
		}
		if target.Host == "" || target.Port == "" || (target.Scheme != "ldap" && target.Scheme != "ldaps") || strings.ContainsAny(target.Host, "/?#@ ") {
			t.Fatalf("%q gives %+v", s, target)
		}
		// What is accepted is accepted again in its normal form.
		if _, err := ldapauth.ParseURL(target.Scheme + "://" + target.Address()); err != nil {
			t.Fatalf("%q: normal form refused: %v", s, err)
		}
	})
}
