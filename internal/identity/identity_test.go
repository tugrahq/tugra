package identity

import (
	"strings"
	"testing"
)

func TestEmail(t *testing.T) {
	for in, want := range map[string]string{
		"Ada@Example.COM":    "ada@example.com",
		"  ada@example.com ": "ada@example.com",
		"ａda@example.com":    "ada@example.com", // full-width letter, folded by NFKC
	} {
		if got, err := Email(in); err != nil || got != want {
			t.Errorf("Email(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "ada", "@example.com", "ada@", "a@b@c", "a da@example.com", "a\x00@example.com", strings.Repeat("a", 250) + "@b.co"} {
		if got, err := Email(in); err == nil {
			t.Errorf("Email(%q) = %q, want an error", in, got)
		}
	}
}

func TestUsername(t *testing.T) {
	if got, err := Username(" Ada.Lovelace "); err != nil || got != "ada.lovelace" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, in := range []string{"", "ada@example.com", "ada lovelace", "a\tb", strings.Repeat("a", 65)} {
		if got, err := Username(in); err == nil {
			t.Errorf("Username(%q) = %q, want an error", in, got)
		}
	}
}

func TestTenantID(t *testing.T) {
	for _, in := range []string{"acme", "a", "acme-2", strings.Repeat("a", 63)} {
		if err := TenantID(in); err != nil {
			t.Errorf("TenantID(%q) = %v", in, err)
		}
	}
	for _, in := range []string{"", "system", "Acme", "-acme", "acme-", "a_b", "a/b", "a b", strings.Repeat("a", 64)} {
		if err := TenantID(in); err == nil {
			t.Errorf("TenantID(%q) accepted", in)
		}
	}
}
