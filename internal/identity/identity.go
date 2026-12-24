// Package identity validates and normalizes identifiers.
package identity

import (
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	maxEmail    = 254
	maxUsername = 64
)

// TenantIDPattern is the form of a tenant id, as a regular expression that
// ECMA 262 (JSON Schema) and RE2 (Go) read the same way.
const TenantIDPattern = `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`

var tenantID = regexp.MustCompile(TenantIDPattern)

// Limits of the values that identity checks, for the API description.
const (
	MaxEmail    = maxEmail
	MaxUsername = maxUsername
)

// Email returns the stored form of an email address.
func Email(s string) (string, error) {
	s = normalize(s)
	local, domain, found := strings.Cut(s, "@")
	if !found || local == "" || domain == "" || strings.Contains(domain, "@") || len(s) > maxEmail || !printable(s) {
		return "", errors.New("invalid email address")
	}
	return s, nil
}

// Username returns the stored form of a username. It cannot contain "@", so it
// never collides with an email address.
func Username(s string) (string, error) {
	s = normalize(s)
	if s == "" || utf8.RuneCountInString(s) > maxUsername || strings.Contains(s, "@") || !printable(s) {
		return "", errors.New("invalid username: 1 to 64 characters without spaces or @")
	}
	return s, nil
}

// WellFormedTenantID reports whether s has the form of a tenant id. It says
// nothing about whether the tenant exists, and "system" has this form.
func WellFormedTenantID(s string) bool { return tenantID.MatchString(s) }

// TenantID checks an identifier for a new tenant.
func TenantID(s string) error {
	if s == "system" {
		return errors.New(`tenant id "system" is reserved`)
	}
	if !tenantID.MatchString(s) {
		return errors.New("invalid tenant id: 1 to 63 lower case letters, digits or inner hyphens")
	}
	return nil
}

// Normalize returns the form in which emails and usernames are compared.
func Normalize(s string) string { return normalize(s) }

func normalize(s string) string {
	return strings.ToLower(norm.NFKC.String(strings.TrimSpace(s)))
}

// printable rejects spaces and invisible characters.
func printable(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsGraphic(r) })
}
