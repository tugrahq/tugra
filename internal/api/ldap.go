package api

import (
	"errors"
	"fmt"
	"maps"
	"strings"
	"unicode"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ldapauth"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// The value rules of the LDAP settings (see rules.go).
func init() {
	maps.Copy(rules, map[string]map[string]any{
		"ldap_url":       {"minLength": 1, "maxLength": ldapauth.MaxURL, "pattern": `^ldaps?://[^\s/?#@]+/?$`},
		"ldap_ca_cert":   {"maxLength": ldapauth.MaxCACert, "pattern": pemPattern},
		"ldap_dn":        {"minLength": 1, "maxLength": ldapauth.MaxDN, "pattern": directory.NoControlPattern},
		"ldap_password":  {"maxLength": ldapauth.MaxPassword, "pattern": directory.NoControlPattern},
		"ldap_filter":    {"minLength": 1, "maxLength": ldapauth.MaxFilter, "pattern": directory.NoControlPattern},
		"ldap_group":     {"maxLength": ldapauth.MaxFilter, "pattern": directory.NoControlPattern},
		"ldap_attribute": {"maxLength": ldapauth.MaxAttribute, "pattern": optional(ldapauth.AttributePattern)},
		"ldap_timeout":   {"minimum": 0, "maximum": ldapauth.MaxTimeoutSeconds},
		"ldap_conns":     {"minimum": 0, "maximum": ldapauth.MaxMaxConnections},
		"ldap_login":     {"maxLength": ldapauth.MaxLogin, "pattern": directory.NoControlPattern},
	})
}

type ldapBody struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
	CACert  string `json:"ca_cert,omitempty"`
	BindDN  string `json:"bind_dn"`

	UserBase    string `json:"user_base"`
	UserFilter  string `json:"user_filter"`
	GroupFilter string `json:"group_filter,omitempty"`

	MailAttribute    string `json:"mail_attribute"`
	NameAttribute    string `json:"name_attribute"`
	SubjectAttribute string `json:"subject_attribute"`

	TimeoutSeconds int  `json:"timeout_seconds"`
	MaxConnections int  `json:"max_connections"`
	LDAPFirst      bool `json:"ldap_first"`

	AllowSignUp    bool     `json:"allow_sign_up"`
	LinkByEmail    bool     `json:"link_by_email"`
	DefaultRoles   []string `json:"default_roles" doc:"the roles of a user that a sign-in creates; empty if there are none"`
	AllowedDomains []string `json:"allowed_domains" doc:"the domains that may sign in; empty if every address may"`

	BindPasswordSet bool `json:"bind_password_set" doc:"a password of the service account is stored; it is never returned"`
}

type ldapInput struct {
	Enabled bool   `json:"enabled,omitempty" doc:"whether the tenant signs people in with the server; false if left out. Off, the settings stay and nobody is looked up there"`
	URL     string `json:"url" doc:"ldaps://host[:636], or ldap://host[:389], which is upgraded with StartTLS before anything is sent. The operator of Tugra has to allow the host and the port for outgoing connections: a server in a private network needs an entry of the operator, and a port other than 389 and 636 needs host:port. No user info, path or query" rule:"ldap_url"`
	CACert  string `json:"ca_cert,omitempty" doc:"PEM of the certificates that the server certificate has to chain to, for the internal authority of a company; when it is set, only these are trusted. Left out, the system roots are. TLS is always verified" rule:"ldap_ca_cert"`

	BindDN       string `json:"bind_dn" doc:"the distinguished name of the service account that searches for people; it needs read access to the attributes below and no more" rule:"ldap_dn"`
	BindPassword string `json:"bind_password,omitempty" doc:"write only; left out, the stored password stays if url and bind_dn do, and a change of one needs a new one" rule:"ldap_password"`

	UserBase    string `json:"user_base" doc:"the distinguished name where the search starts, such as ou=people,dc=example,dc=com; the whole subtree is searched" rule:"ldap_dn"`
	UserFilter  string `json:"user_filter" doc:"the search filter, with {login} (or {email}, the same) where the login that the person typed goes, such as (&(objectClass=person)(mail={login})) or, for Active Directory, (&(objectClass=user)(sAMAccountName={login})). The value is escaped, so it cannot add a condition. The search has to find exactly one entry" rule:"ldap_filter"`
	GroupFilter string `json:"group_filter,omitempty" doc:"a second filter that the entry has to match too, without placeholders, such as (memberOf=cn=tugra,ou=groups,dc=example,dc=com); for nested groups in Active Directory (memberOf:1.2.840.113556.1.4.1941:=cn=...)" rule:"ldap_group"`

	MailAttribute    string `json:"mail_attribute,omitempty" doc:"the attribute with the address; mail if left out" rule:"ldap_attribute"`
	NameAttribute    string `json:"name_attribute,omitempty" doc:"the attribute with the display name; displayName if left out" rule:"ldap_attribute"`
	SubjectAttribute string `json:"subject_attribute,omitempty" doc:"the attribute with the stable identifier that the identity is linked by, one value that does not change and is not reused: entryUUID (OpenLDAP, the default), objectGUID (Active Directory); never the DN or the login" rule:"ldap_attribute"`

	TimeoutSeconds int  `json:"timeout_seconds,omitempty" doc:"the time of one sign-in at the server, connect, TLS, search and bind together; 5 if left out" rule:"ldap_timeout"`
	MaxConnections int  `json:"max_connections,omitempty" doc:"how many sign-ins of the tenant one instance runs at the server at once; 5 if left out" rule:"ldap_conns"`
	LDAPFirst      bool `json:"ldap_first,omitempty" doc:"also check the server first for a person who has a local password, which stays the second chance. Without it a person with a local password signs in with it, and the server is for the others"`

	AllowSignUp    bool     `json:"allow_sign_up,omitempty" doc:"whether a person of the directory who has no account here gets one at the first sign-in; false if left out"`
	LinkByEmail    bool     `json:"link_by_email,omitempty" doc:"link the entry to the existing user that has its address, at the first sign-in. false if left out. It needs allowed_domains, and the caller has to hold every tugra: permission, because the setting can take over any user; a user with a tugra: permission is never linked this way"`
	DefaultRoles   []string `json:"default_roles,omitempty" doc:"ids of roles that a user gets when a sign-in creates it, and no other user; at most 20; each has to exist, and the caller has to be allowed to assign it" rule:"idp_roles" item:"role_id"`
	AllowedDomains []string `json:"allowed_domains,omitempty" doc:"if there are any, only an entry with an address of one of these domains may sign in; lower case; at most 50" rule:"idp_domains" item:"idp_domain"`
}

type ldapTestInput struct {
	Login string `json:"login,omitempty" doc:"if set, the search is made for this login too, and the answer says whether it finds exactly one entry; no password is tried" rule:"ldap_login"`
}

type ldapTestBody struct {
	OK    bool   `json:"ok" doc:"true if the server was reached, the service account bound and, with a login, one entry was found"`
	Error string `json:"error,omitempty" enum:"blocked_address,blocked_scheme,too_large,timeout,unreachable,bad_response,tls_failed,service_bind_failed,search_failed,busy,not_found,ambiguous,no_subject" doc:"what went wrong, as a class: blocked_address (the egress rules of the installation do not allow the host or the port), timeout, unreachable, tls_failed (the certificate is not trusted, or the server has no TLS), service_bind_failed, search_failed, busy, and with a login not_found, ambiguous or no_subject. Never a message, a name or an address of the server"`
}

// WithLDAP gives the API the LDAP settings of the tenants and what tests them.
// Without it the routes answer not found.
func (a *API) WithLDAP(s *ldapauth.Store, c *ldapauth.Client) *API {
	a.ldapStore, a.ldapClient = s, c
	return a
}

func (c *call) ldap() (*ldapauth.Store, error) {
	if c.ldapStore == nil || c.tenant == directory.SystemTenant {
		return nil, directory.ErrNotFound
	}
	return c.ldapStore, nil
}

func toLDAPBody(s ldapauth.Stored) ldapBody {
	return ldapBody{
		Enabled: s.Enabled, URL: s.URL, CACert: s.CACert, BindDN: s.BindDN, UserBase: s.UserBase, UserFilter: s.UserFilter, GroupFilter: s.GroupFilter,
		MailAttribute: s.MailAttribute, NameAttribute: s.NameAttribute, SubjectAttribute: s.SubjectAttribute,
		TimeoutSeconds: s.TimeoutSeconds, MaxConnections: s.MaxConnections, LDAPFirst: s.LDAPFirst,
		AllowSignUp: s.AllowSignUp, LinkByEmail: s.LinkByEmail, DefaultRoles: s.DefaultRoles, AllowedDomains: s.AllowedDomains,
		BindPasswordSet: s.PasswordSet,
	}
}

func getLDAP(c *call) (any, error) {
	store, err := c.ldap()
	if err != nil {
		return nil, err
	}
	s, err := store.Get(c.ctx(), c.tenant)
	if err != nil {
		return nil, err
	}
	return toLDAPBody(s), nil
}

func putLDAP(c *call) (any, error) {
	store, err := c.ldap()
	if err != nil {
		return nil, err
	}
	in, err := decode[ldapInput](c)
	if err != nil {
		return nil, err
	}
	// No secret, DN, filter or address is part of the details: the event says what
	// kind of change it is.
	c.details = map[string]any{
		"enabled": in.Enabled, "ldap_first": in.LDAPFirst, "allow_sign_up": in.AllowSignUp, "link_by_email": in.LinkByEmail,
		"default_roles": in.DefaultRoles, "allowed_domains": len(in.AllowedDomains), "group_filter_set": in.GroupFilter != "", "ca_cert_set": in.CACert != "",
	}
	// A setting that links by address can take over any user of the tenant, so the
	// caller has to be allowed to be any of them (the escalation rule).
	if in.LinkByEmail {
		if err := c.p.MayHandleRole(directory.ManagementPermissions, directory.ManagementPermissions); err != nil {
			return nil, err
		}
	}
	// The roles are given to whoever signs up, so the caller may name only the
	// roles that the caller could assign to a user.
	for _, role := range in.DefaultRoles {
		permissions, err := directory.RolePermissions(c.ctx(), c.pool, c.tenant, role)
		if errors.Is(err, directory.ErrNotFound) {
			return nil, fmt.Errorf("%w: default_roles: the role %q does not exist", directory.ErrInvalid, role)
		}
		if err != nil {
			return nil, err
		}
		if err := c.p.MayHandleRole(permissions, permissions); err != nil {
			return nil, err
		}
	}
	err = store.Put(c.ctx(), c.tenant, ldapauth.Settings{
		Enabled: in.Enabled, URL: in.URL, CACert: in.CACert, BindDN: in.BindDN, BindPassword: in.BindPassword,
		UserBase: in.UserBase, UserFilter: in.UserFilter, GroupFilter: in.GroupFilter,
		MailAttribute: in.MailAttribute, NameAttribute: in.NameAttribute, SubjectAttribute: in.SubjectAttribute,
		TimeoutSeconds: in.TimeoutSeconds, MaxConnections: in.MaxConnections, LDAPFirst: in.LDAPFirst,
		AllowSignUp: in.AllowSignUp, LinkByEmail: in.LinkByEmail, DefaultRoles: in.DefaultRoles, AllowedDomains: in.AllowedDomains,
	})
	if err != nil {
		return nil, err
	}
	return getLDAP(c)
}

func deleteLDAP(c *call) (any, error) {
	store, err := c.ldap()
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"removed": true}
	return nil, store.Delete(c.ctx(), c.tenant)
}

// testLDAP connects to the stored server, binds as the service account and, if
// the request has a login, searches for it. It never binds as a person. The
// answer names a class of failure and nothing else, so that it cannot be used to
// look at the network behind Tugra.
func testLDAP(c *call) (any, error) {
	store, err := c.ldap()
	if err != nil {
		return nil, err
	}
	if c.ldapClient == nil {
		return nil, directory.ErrNotFound
	}
	in, err := decode[ldapTestInput](c)
	if err != nil {
		return nil, err
	}
	if len(in.Login) > ldapauth.MaxLogin || strings.ContainsFunc(in.Login, unicode.IsControl) {
		return nil, invalid("login: at most %d bytes, no control characters", ldapauth.MaxLogin)
	}
	set, err := store.Test(c.ctx(), c.tenant)
	if err != nil {
		return nil, err
	}
	if c.mail.Limiter != nil {
		if _, err := c.mail.Limiter.Allow(c.ctx(), ratelimit.IDPTest, c.tenant, ratelimit.Subjects{User: c.p.Realm + "/" + c.p.Subject}); err != nil {
			return nil, err
		}
	}
	out := ldapTestBody{OK: true}
	if err := c.ldapClient.Test(c.ctx(), c.tenant, set, in.Login); err != nil {
		out = ldapTestBody{Error: ldapauth.ClassOf(err)}
	}
	c.details = map[string]any{"ok": out.OK, "login_searched": in.Login != ""}
	if !out.OK {
		c.details["error"] = out.Error
	}
	return out, nil
}
