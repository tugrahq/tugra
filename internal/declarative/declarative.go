// Package declarative reads and validates the configuration file. The file
// describes the stable parts of an installation, as docs/declarative-config.md
// says. This package only reads it: a file that is wrong in any way is an error
// that stops startup.
package declarative

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v4"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/mail"
)

const (
	// Version is the only schema version this release reads.
	Version = 1
	// maxFileSize bounds the file, which is read whole.
	maxFileSize = 1 << 20
	// maxErrors bounds what one wrong file reports.
	maxErrors = 50
)

// File is what the configuration file says, validated.
type File struct {
	// Revision is zero if the file has none.
	Revision int64
	System   System
	Tenants  []Tenant
}

// System holds what is defined in the system realm.
type System struct {
	// Settings are complete, as those of a tenant. Defined is false if the file
	// has no settings block for the system realm: they are then not owned.
	Settings        directory.Settings
	SettingsDefined bool
	Clients         []Client
	// SMTP is nil if the file does not define it.
	SMTP *SMTP
}

// SMTP is an smtp block. The password is apart, so that it does not show up
// when the settings are printed.
type SMTP struct {
	mail.Settings
	Password Secret
}

// IdentityProvider is a block of identity_providers: Google, Apple, Microsoft,
// GitHub or a generic OpenID Connect provider (Provider is its slug). The
// secret is apart, so that it does not show up when the block is printed: the
// client secret, or the private key of Apple.
type IdentityProvider struct {
	Provider    string
	ClientID    string
	Enabled     bool
	AllowSignUp bool
	// AdditionalClientIDs are the extra audiences of the native sign-in.
	AdditionalClientIDs []string
	// DefaultRoles and AllowedDomains see idpstore.Config.
	DefaultRoles, AllowedDomains []string
	// TeamID and KeyID are Apple's.
	TeamID, KeyID string
	// MicrosoftTenant is the tenant setting of Microsoft.
	MicrosoftTenant string
	// Issuer, Scopes, ButtonLabel, LinkByEmail and EmailTrust are those of a
	// generic provider, see idpstore.Config.
	Issuer      string
	Scopes      []string
	ButtonLabel string
	LinkByEmail bool
	EmailTrust  string
	// SAML is set for a SAML provider; ClientID is then the entity id of Tugra.
	SAML   *idpstore.SAML
	Secret Secret
}

// Tenant is a tenant and the objects the file defines in it.
type Tenant struct {
	ID, Name string
	// Settings are complete: what the file omits has its default.
	Settings    directory.Settings
	Permissions []Permission
	Roles       []Role
	Clients     []Client
	// SMTP is nil if the file does not define it.
	SMTP *SMTP
	// IdentityProviders are the providers that the file defines, google
	// before apple, microsoft and github. A provider that is not here is not owned by the file.
	IdentityProviders []IdentityProvider
	// Adopt claims an existing object that was not defined by the file.
	Adopt bool
}

// Permission is an application permission.
type Permission struct {
	Name  string
	Adopt bool
}

// Role is a role and its permissions.
type Role struct {
	ID, Name    string
	Permissions []string
	Adopt       bool
}

// Client is a client and its secrets. The roles are ids of roles of the same
// tenant: whether they exist is for whoever applies the file to check.
type Client struct {
	directory.Client
	Secrets []Secret
	Roles   []string
	Adopt   bool
}

// Load reads and validates the file at path. References to environment
// variables and files are replaced by their values. Every problem is reported,
// and no error contains a secret.
func Load(path string, env Env) (File, error) {
	f, err := os.Open(path) //nolint:gosec // the operator names the configuration file
	if err != nil {
		return File{}, fmt.Errorf("cannot read the configuration file: %s", reason(err))
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return File{}, fmt.Errorf("cannot read the configuration file: %s", reason(err))
	}
	return Parse(data, env)
}

// Parse validates the content of a configuration file.
func Parse(data []byte, env Env) (File, error) {
	file, resolved, err := parse(data, env)
	if err != nil {
		// A reference can sit in a field that is not a secret, and the
		// validation then quotes the value. No error shows what a reference
		// resolved to.
		msg := err.Error()
		slices.SortFunc(resolved, func(a, b string) int { return len(b) - len(a) })
		for _, value := range resolved {
			msg = strings.ReplaceAll(msg, value, "[redacted]")
		}
		if msg != err.Error() {
			err = errors.New(msg)
		}
	}
	return file, err
}

// parse is Parse. It also returns the values that references resolved to.
func parse(data []byte, env Env) (File, []string, error) {
	var resolved []string
	lookup, read := env.lookup, env.read
	env = Env{
		Lookup: func(name string) (string, bool) {
			value, ok := lookup(name)
			resolved = append(resolved, value)
			return value, ok
		},
		ReadFile: func(path string) ([]byte, error) {
			data, err := read(path)
			resolved = append(resolved, strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"))
			return data, err
		},
	}
	file, err := parseFile(data, env)
	resolved = slices.DeleteFunc(resolved, func(v string) bool { return v == "" })
	return file, resolved, err
}

func parseFile(data []byte, env Env) (File, error) {
	if len(data) > maxFileSize {
		return File{}, fmt.Errorf("the configuration file is larger than %d bytes", maxFileSize)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return File{}, fmt.Errorf("the configuration file is not valid YAML: %w", err)
	}
	if root.Kind == 0 || len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return File{}, errors.New("the configuration file must be a YAML mapping")
	}
	if err := expand(&root, env); err != nil {
		return File{}, fmt.Errorf("the configuration file has references that cannot be resolved:\n%w", err)
	}
	// Decoding the expanded tree again, strictly, makes unknown keys and duplicates errors.
	expanded, err := yaml.Marshal(&root)
	if err != nil {
		return File{}, fmt.Errorf("the configuration file cannot be read: %w", err)
	}
	var raw rawFile
	dec := yaml.NewDecoder(bytes.NewReader(expanded))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return File{}, fmt.Errorf("the configuration file is wrong: %s", describe(err))
	}
	v := &validator{lines: lineIndex(&root)}
	file := v.file(raw)
	if len(v.errs) > 0 {
		shown := v.errs
		if len(shown) > maxErrors {
			shown = append(slices.Clone(shown[:maxErrors]), fmt.Errorf("and %d more", len(v.errs)-maxErrors))
		}
		return File{}, fmt.Errorf("the configuration file is wrong:\n%w", errors.Join(shown...))
	}
	return file, nil
}

// quoted matches what the YAML decoder quotes of a value in a type error, for
// example: cannot construct !!str `TOPSECR...` into int. The start of a value
// that a reference resolved to would show there.
var quoted = regexp.MustCompile("`[^`]*`")

// describe words an error of the YAML decoder, which names a line and a kind
// of problem. It never quotes any part of a value.
func describe(err error) string {
	return quoted.ReplaceAllString(err.Error(), "[value]")
}

// The raw types mirror the file. A field of the type yaml.Node is one that the
// format names but this release does not support yet.

type rawFile struct {
	Version  *int        `yaml:"version"`
	Revision int64       `yaml:"revision"`
	System   *rawSystem  `yaml:"system"`
	Tenants  []rawTenant `yaml:"tenants"`
}

type rawSystem struct {
	Settings *rawSettings `yaml:"settings"`
	SMTP     *rawSMTP     `yaml:"smtp"`
	Clients  []rawClient  `yaml:"clients"`
}

type rawTenant struct {
	ID       string       `yaml:"id"`
	Name     string       `yaml:"name"`
	Adopt    bool         `yaml:"adopt"`
	Settings *rawSettings `yaml:"settings"`
	SMTP     *rawSMTP     `yaml:"smtp"`
	// IdentityProviders is a mapping of google, apple, microsoft, github and oidc (a mapping of slugs).
	IdentityProviders *rawProviders   `yaml:"identity_providers"`
	Permissions       []rawPermission `yaml:"permissions"`
	Roles             []rawRole       `yaml:"roles"`
	Clients           []rawClient     `yaml:"clients"`
}

type rawSettings struct {
	RefreshIdle *string `yaml:"refresh_token_idle_ttl"`
	RefreshMax  *string `yaml:"refresh_token_max_ttl"`
	SSOIdle     *string `yaml:"sso_session_idle_ttl"`
	SSOMax      *string `yaml:"sso_session_max_ttl"`
	Invitation  *string `yaml:"invitation_ttl"`

	TokenMetadataClaims []string `yaml:"token_metadata_claims"`

	PageTitle string `yaml:"page_title"`
	Logo      string `yaml:"logo"`

	PasswordMinLength yaml.Node `yaml:"password_min_length"`
	MFA               *string   `yaml:"mfa"`
	SecurityNotices   *string   `yaml:"security_notices"`
	AccountPage       *string   `yaml:"account_page"`
	TokenClaims       *string   `yaml:"token_claims"`

	PersonalAccessTokens              *string `yaml:"personal_access_tokens"`
	PersonalAccessTokenMaxDays        *int    `yaml:"personal_access_token_max_days"`
	PersonalAccessTokenPasswordChange *string `yaml:"personal_access_token_password_change"`
	DefaultLocale                     *string `yaml:"default_locale"`
	SCIMEmailVerified                 *string `yaml:"scim_email_verified"`

	SuspiciousSignIn *string `yaml:"suspicious_sign_in"`

	AccessTokenTTL yaml.Node `yaml:"access_token_ttl"`
}

type rawSMTP struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Security string `yaml:"security"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	From     string `yaml:"from"`
	FromName string `yaml:"from_name"`

	AllowedSenderDomains []string `yaml:"allowed_sender_domains"`
}

type rawProviders struct {
	Google    *rawProvider  `yaml:"google"`
	Apple     *rawApple     `yaml:"apple"`
	Microsoft *rawMicrosoft `yaml:"microsoft"`
	GitHub    *rawProvider  `yaml:"github"`
	// OIDC maps the slug of each generic provider to its block.
	OIDC map[string]*rawOIDC `yaml:"oidc"`
	// SAML maps the slug of each SAML provider to its block.
	SAML map[string]*rawSAML `yaml:"saml"`
}

// rawSAML is the block of a SAML provider. It has no secret.
type rawSAML struct {
	Enabled          *bool    `yaml:"enabled"`
	EntityID         string   `yaml:"entity_id"`
	MetadataURL      string   `yaml:"metadata_url"`
	MetadataXML      string   `yaml:"metadata_xml"`
	EmailAttribute   string   `yaml:"email_attribute"`
	NameAttribute    string   `yaml:"name_attribute"`
	SubjectAttribute string   `yaml:"subject_attribute"`
	ButtonLabel      string   `yaml:"button_label"`
	AllowSignUp      bool     `yaml:"allow_sign_up"`
	LinkByEmail      bool     `yaml:"link_by_email"`
	EmailTrust       string   `yaml:"email_trust"`
	DefaultRoles     []string `yaml:"default_roles"`
	AllowedDomains   []string `yaml:"allowed_domains"`
}

// rawOIDC is the block of a generic OpenID Connect provider.
type rawOIDC struct {
	Enabled        *bool    `yaml:"enabled"`
	Issuer         string   `yaml:"issuer"`
	ClientID       string   `yaml:"client_id"`
	ClientSecret   string   `yaml:"client_secret"`
	Scopes         []string `yaml:"scopes"`
	ButtonLabel    string   `yaml:"button_label"`
	AllowSignUp    bool     `yaml:"allow_sign_up"`
	LinkByEmail    bool     `yaml:"link_by_email"`
	EmailTrust     string   `yaml:"email_trust"`
	DefaultRoles   []string `yaml:"default_roles"`
	AllowedDomains []string `yaml:"allowed_domains"`
}

// rawProvider is the block of Google.
type rawProvider struct {
	Enabled      *bool  `yaml:"enabled"`
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	AllowSignUp  bool   `yaml:"allow_sign_up"`
	// AdditionalClientIDs are the other audiences of the native sign-in.
	AdditionalClientIDs []string `yaml:"additional_client_ids"`
	// DefaultRoles are given to a user that a sign-in with the provider creates.
	DefaultRoles []string `yaml:"default_roles"`
	// AllowedDomains limit every sign-in with the provider.
	AllowedDomains []string `yaml:"allowed_domains"`
}

// rawMicrosoft is the block of Microsoft.
type rawMicrosoft struct {
	Enabled        *bool    `yaml:"enabled"`
	ClientID       string   `yaml:"client_id"`
	ClientSecret   string   `yaml:"client_secret"`
	Tenant         string   `yaml:"tenant"`
	AllowSignUp    bool     `yaml:"allow_sign_up"`
	DefaultRoles   []string `yaml:"default_roles"`
	AllowedDomains []string `yaml:"allowed_domains"`
}

// rawApple is the block of Apple.
type rawApple struct {
	Enabled     *bool  `yaml:"enabled"`
	ClientID    string `yaml:"client_id"`
	TeamID      string `yaml:"team_id"`
	KeyID       string `yaml:"key_id"`
	PrivateKey  string `yaml:"private_key"`
	AllowSignUp bool   `yaml:"allow_sign_up"`
	// AdditionalClientIDs are the other audiences of the native sign-in, such as
	// the bundle id of an iOS app.
	AdditionalClientIDs []string `yaml:"additional_client_ids"`
	DefaultRoles        []string `yaml:"default_roles"`
	AllowedDomains      []string `yaml:"allowed_domains"`
	// ClientSecret is not a key of Apple. It is read, to say so.
	ClientSecret *string `yaml:"client_secret"`
}

type rawRole struct {
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Permissions []string `yaml:"permissions"`
	Adopt       bool     `yaml:"adopt"`
}

type rawClient struct {
	ID            string   `yaml:"id"`
	Name          string   `yaml:"name"`
	Audience      string   `yaml:"audience"`
	Secret        *string  `yaml:"secret"`
	Secrets       []string `yaml:"secrets"`
	Grants        []string `yaml:"grants"`
	Public        bool     `yaml:"public"`
	ManagementAPI bool     `yaml:"management_api"`
	Disabled      bool     `yaml:"disabled"`
	Roles         []string `yaml:"roles"`
	Adopt         bool     `yaml:"adopt"`

	RedirectURIs           []string `yaml:"redirect_uris"`
	PostLogoutRedirectURIs []string `yaml:"post_logout_redirect_uris"`
	Scopes                 []string `yaml:"scopes"`
	LoginURL               string   `yaml:"login_url"`
	LoginClient            string   `yaml:"login_client"`

	BackchannelLogoutURI             string `yaml:"backchannel_logout_uri"`
	BackchannelLogoutSessionRequired bool   `yaml:"backchannel_logout_session_required"`
	RequireConsent                   bool   `yaml:"require_consent"`
}

// rawPermission is a name, or a mapping with a name and adopt.
type rawPermission struct {
	Name  string
	Adopt bool
}

func (p *rawPermission) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&p.Name)
	}
	var full struct {
		Name  string `yaml:"name"`
		Adopt bool   `yaml:"adopt"`
	}
	dec := n // a mapping: strict like the rest of the file
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(dec); err != nil {
		return err
	}
	d := yaml.NewDecoder(&buf)
	d.KnownFields(true)
	if err := d.Decode(&full); err != nil {
		return errors.New(describe(err))
	}
	p.Name, p.Adopt = full.Name, full.Adopt
	return nil
}

type validator struct {
	errs []error
	// lines maps a path of the file, such as tenants[0].roles[1], to its line.
	lines map[string]int
}

// add records a problem. The message starts with the line of the file, where
// the path can be found there, so that an operator can go to it.
func (v *validator) add(path, format string, args ...any) {
	msg := fmt.Sprintf("%s: %s", path, fmt.Sprintf(format, args...))
	if line := v.line(path); line > 0 {
		msg = fmt.Sprintf("line %d: %s", line, msg)
	}
	v.errs = append(v.errs, errors.New(msg))
}

// annotation is what the validator adds to a path to make it readable: the id
// of an object, such as in tenants[0] (acme), or the number of a secret.
var annotation = regexp.MustCompile(`( \([^)]*\)| #\d+)`)

// line returns the line of a path, or of the nearest part of it that the file
// has: a missing key is reported at the object that should have it. It returns
// 0 if there is none.
func (v *validator) line(path string) int {
	path = annotation.ReplaceAllString(path, "")
	for path != "" {
		if line, ok := v.lines[path]; ok {
			return line
		}
		i := strings.LastIndexAny(path, ".[")
		if i < 0 {
			return 0
		}
		path = path[:i]
	}
	return 0
}

// lineIndex returns the line of every key and list item of the document, by
// path. It reads the tree before references are replaced, which keeps lines.
func lineIndex(root *yaml.Node) map[string]int {
	lines := map[string]int{}
	var walk func(n *yaml.Node, path string)
	walk = func(n *yaml.Node, path string) {
		switch n.Kind {
		case yaml.DocumentNode:
			for _, c := range n.Content {
				walk(c, path)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(n.Content); i += 2 {
				key := n.Content[i]
				child := key.Value
				if path != "" {
					child = path + "." + key.Value
				}
				if _, seen := lines[child]; !seen {
					lines[child] = key.Line
				}
				walk(n.Content[i+1], child)
			}
		case yaml.SequenceNode:
			for i, c := range n.Content {
				child := fmt.Sprintf("%s[%d]", path, i)
				lines[child] = c.Line
				walk(c, child)
			}
		}
	}
	walk(root, "")
	return lines
}

func (v *validator) check(path string, err error) {
	if err != nil {
		v.add(path, "%s", strings.TrimPrefix(err.Error(), directory.ErrInvalid.Error()+": "))
	}
}

// unsupported reports a key that the format names and this release lacks.
func (v *validator) unsupported(path, key string, n yaml.Node) {
	if n.Kind != 0 {
		// The line is the key's line in the file. The node itself comes from
		// the re-encoded document, whose lines are not those of the file.
		msg := fmt.Sprintf("%s: %q is not supported by this version", path, key)
		if line := v.line(path + "." + key); line > 0 {
			msg = fmt.Sprintf("line %d: %s", line, msg)
		}
		v.errs = append(v.errs, errors.New(msg))
	}
}

func (v *validator) file(raw rawFile) File {
	switch {
	case raw.Version == nil:
		v.add("version", "is required, and must be %d", Version)
	case *raw.Version != Version:
		v.add("version", "%d is not supported: this version reads schema version %d", *raw.Version, Version)
	}
	if raw.Revision < 0 {
		v.add("revision", "must not be negative")
	}
	out := File{Revision: raw.Revision}
	if raw.System != nil {
		out.System.Settings = directory.DefaultSettings
		if raw.System.Settings != nil {
			out.System.Settings, out.System.SettingsDefined = v.settings("system.settings", *raw.System.Settings), true
			if out.System.Settings.PersonalTokens == directory.PersonalTokensOn {
				v.add("system.settings.personal_access_tokens", "the system realm has no personal access tokens")
			}
		}
		out.System.SMTP = v.smtp("system.smtp", directory.SystemTenant, raw.System.SMTP)
		out.System.Clients = v.clients("system.clients", directory.SystemTenant, raw.System.Clients)
	}
	seen := map[string]bool{}
	for i, t := range raw.Tenants {
		path := fmt.Sprintf("tenants[%d]", i)
		if t.ID != "" {
			path = fmt.Sprintf("tenants[%d] (%s)", i, t.ID)
		}
		if seen[t.ID] {
			v.add(path, "the id is used twice")
		}
		seen[t.ID] = true
		out.Tenants = append(out.Tenants, v.tenant(path, t))
	}
	return out
}

func (v *validator) tenant(path string, t rawTenant) Tenant {
	if err := identity.TenantID(t.ID); err != nil {
		v.add(path, "%v", err)
	}
	out := Tenant{ID: t.ID, Name: t.Name, Adopt: t.Adopt, Settings: directory.DefaultSettings}
	out.SMTP = v.smtp(path+".smtp", t.ID, t.SMTP)
	out.IdentityProviders = v.identityProviders(path+".identity_providers", t.IdentityProviders)
	if t.Settings != nil {
		out.Settings = v.settings(path+".settings", *t.Settings)
	}

	names := map[string]bool{}
	for i, p := range t.Permissions {
		ppath := fmt.Sprintf("%s.permissions[%d]", path, i)
		v.check(ppath, directory.ValidatePermission(p.Name))
		if names[p.Name] {
			v.add(ppath, "%q is listed twice", p.Name)
		}
		names[p.Name] = true
		out.Permissions = append(out.Permissions, Permission(p))
	}
	ids := map[string]bool{}
	for i, r := range t.Roles {
		rpath := fmt.Sprintf("%s.roles[%d] (%s)", path, i, r.ID)
		role := directory.Role{ID: r.ID, Name: r.Name, Permissions: r.Permissions}
		v.check(rpath, directory.ValidateRole(role))
		v.check(rpath+".name", checkName(r.Name))
		if ids[r.ID] {
			v.add(rpath, "the id is used twice")
		}
		ids[r.ID] = true
		if dup := duplicate(r.Permissions); dup != "" {
			v.add(rpath, "the permission %q is listed twice", dup)
		}
		out.Roles = append(out.Roles, Role{ID: r.ID, Name: r.Name, Permissions: slices.Clone(r.Permissions), Adopt: r.Adopt})
	}
	out.Clients = v.clients(path+".clients", t.ID, t.Clients)
	return out
}

// smtp returns nil if there is no block. The file is trusted, so it may name a
// server in a private network.
func (v *validator) smtp(path, tenant string, raw *rawSMTP) *SMTP {
	if raw == nil {
		return nil
	}
	s := mail.Settings{
		Host: raw.Host, Port: raw.Port, Security: raw.Security, Username: raw.Username, Password: raw.Password,
		From: raw.From, FromName: raw.FromName, AllowedSenderDomains: raw.AllowedSenderDomains,
	}.Normalized()
	v.check(path, s.Validate(tenant))
	if (s.Username == "") != (s.Password == "") {
		v.add(path, "username and password go together")
	}
	out := &SMTP{Settings: s, Password: Secret(s.Password)}
	out.Settings.Password = ""
	return out
}

// identityProviders returns the blocks of the file, which are checked as a write
// of the API is. Each needs its secret: the file is the whole definition.
func (v *validator) identityProviders(path string, raw *rawProviders) []IdentityProvider {
	if raw == nil {
		return nil
	}
	var out []IdentityProvider
	enabled := func(p *bool) bool { return p == nil || *p } // a block that is there is on, unless it says not
	if g := raw.Google; g != nil {
		cfg := idpstore.Config{Provider: idpstore.Google, ClientID: g.ClientID, Enabled: enabled(g.Enabled), AllowSignUp: g.AllowSignUp, AdditionalClientIDs: g.AdditionalClientIDs, DefaultRoles: g.DefaultRoles, AllowedDomains: g.AllowedDomains, ClientSecret: []byte(g.ClientSecret)}
		gpath := path + "." + idpstore.Google
		v.check(gpath, idpstore.Validate(cfg))
		if g.ClientSecret == "" {
			v.add(gpath, "client_secret is required")
		}
		out = append(out, IdentityProvider{Provider: idpstore.Google, ClientID: g.ClientID, Enabled: cfg.Enabled, AllowSignUp: g.AllowSignUp, AdditionalClientIDs: g.AdditionalClientIDs, DefaultRoles: g.DefaultRoles, AllowedDomains: g.AllowedDomains, Secret: Secret(g.ClientSecret)})
	}
	if m := raw.Microsoft; m != nil {
		cfg := idpstore.Config{Provider: idpstore.Microsoft, ClientID: m.ClientID, Enabled: enabled(m.Enabled), AllowSignUp: m.AllowSignUp, DefaultRoles: m.DefaultRoles, AllowedDomains: m.AllowedDomains, ClientSecret: []byte(m.ClientSecret), MicrosoftTenant: m.Tenant}
		mpath := path + "." + idpstore.Microsoft
		v.check(mpath, idpstore.Validate(cfg))
		if m.ClientSecret == "" {
			v.add(mpath, "client_secret is required")
		}
		out = append(out, IdentityProvider{Provider: idpstore.Microsoft, ClientID: m.ClientID, Enabled: cfg.Enabled, AllowSignUp: m.AllowSignUp, DefaultRoles: m.DefaultRoles, AllowedDomains: m.AllowedDomains, MicrosoftTenant: m.Tenant, Secret: Secret(m.ClientSecret)})
	}
	if g := raw.GitHub; g != nil {
		cfg := idpstore.Config{Provider: idpstore.GitHub, ClientID: g.ClientID, Enabled: enabled(g.Enabled), AllowSignUp: g.AllowSignUp, AdditionalClientIDs: g.AdditionalClientIDs, DefaultRoles: g.DefaultRoles, AllowedDomains: g.AllowedDomains, ClientSecret: []byte(g.ClientSecret)}
		gpath := path + "." + idpstore.GitHub
		v.check(gpath, idpstore.Validate(cfg))
		if g.ClientSecret == "" {
			v.add(gpath, "client_secret is required")
		}
		out = append(out, IdentityProvider{Provider: idpstore.GitHub, ClientID: g.ClientID, Enabled: cfg.Enabled, AllowSignUp: g.AllowSignUp, DefaultRoles: g.DefaultRoles, AllowedDomains: g.AllowedDomains, Secret: Secret(g.ClientSecret)})
	}
	if a := raw.Apple; a != nil {
		cfg := idpstore.Config{Provider: idpstore.Apple, ClientID: a.ClientID, Enabled: enabled(a.Enabled), AllowSignUp: a.AllowSignUp, AdditionalClientIDs: a.AdditionalClientIDs, DefaultRoles: a.DefaultRoles, AllowedDomains: a.AllowedDomains, TeamID: a.TeamID, KeyID: a.KeyID, PrivateKey: []byte(a.PrivateKey)}
		apath := path + "." + idpstore.Apple
		if a.ClientSecret != nil {
			v.add(apath, "client_secret is for google: apple takes a private_key")
		}
		v.check(apath, idpstore.Validate(cfg))
		if a.PrivateKey == "" {
			v.add(apath, "private_key is required")
		}
		out = append(out, IdentityProvider{Provider: idpstore.Apple, ClientID: a.ClientID, Enabled: cfg.Enabled, AllowSignUp: a.AllowSignUp, AdditionalClientIDs: a.AdditionalClientIDs, DefaultRoles: a.DefaultRoles, AllowedDomains: a.AllowedDomains, TeamID: a.TeamID, KeyID: a.KeyID, Secret: Secret(a.PrivateKey)})
	}
	for _, slug := range slices.Sorted(maps.Keys(raw.OIDC)) {
		o := raw.OIDC[slug]
		opath := path + ".oidc." + slug
		if o == nil {
			v.add(opath, "the block is empty")
			continue
		}
		cfg := idpstore.Config{
			Provider: slug, ClientID: o.ClientID, Enabled: enabled(o.Enabled), AllowSignUp: o.AllowSignUp, DefaultRoles: o.DefaultRoles, AllowedDomains: o.AllowedDomains,
			ClientSecret: []byte(o.ClientSecret), Issuer: o.Issuer, Scopes: o.Scopes, ButtonLabel: o.ButtonLabel, LinkByEmail: o.LinkByEmail, EmailTrust: o.EmailTrust,
		}
		if !idpstore.Slug(slug) {
			v.add(opath, "the key is not a slug: 3 to 32 lower case letters, digits and hyphens, a letter first, and not a reserved word")
			continue
		}
		v.check(opath, idpstore.Validate(cfg))
		if o.ClientSecret == "" {
			v.add(opath, "client_secret is required")
		}
		out = append(out, IdentityProvider{
			Provider: slug, ClientID: o.ClientID, Enabled: cfg.Enabled, AllowSignUp: o.AllowSignUp, DefaultRoles: o.DefaultRoles, AllowedDomains: o.AllowedDomains,
			Issuer: o.Issuer, Scopes: o.Scopes, ButtonLabel: o.ButtonLabel, LinkByEmail: o.LinkByEmail, EmailTrust: o.EmailTrust, Secret: Secret(o.ClientSecret),
		})
	}
	for _, slug := range slices.Sorted(maps.Keys(raw.SAML)) {
		o := raw.SAML[slug]
		spath := path + ".saml." + slug
		if o == nil {
			v.add(spath, "the block is empty")
			continue
		}
		if !idpstore.Slug(slug) {
			v.add(spath, "the key is not a slug: 3 to 32 lower case letters, digits and hyphens, a letter first, and not a reserved word")
			continue
		}
		if raw.OIDC[slug] != nil {
			v.add(spath, "the slug is also an oidc provider")
			continue
		}
		m := &idpstore.SAML{
			MetadataURL: o.MetadataURL, MetadataXML: o.MetadataXML,
			EmailAttribute: o.EmailAttribute, NameAttribute: o.NameAttribute, SubjectAttribute: o.SubjectAttribute,
		}
		cfg := idpstore.Config{
			Provider: slug, ClientID: o.EntityID, Enabled: enabled(o.Enabled), AllowSignUp: o.AllowSignUp, DefaultRoles: o.DefaultRoles, AllowedDomains: o.AllowedDomains,
			ButtonLabel: o.ButtonLabel, LinkByEmail: o.LinkByEmail, EmailTrust: o.EmailTrust, SAML: m,
		}
		v.check(spath, idpstore.Validate(cfg))
		if o.MetadataURL == "" && o.MetadataXML == "" {
			v.add(spath, "metadata_url or metadata_xml is required")
		}
		out = append(out, IdentityProvider{
			Provider: slug, ClientID: o.EntityID, Enabled: cfg.Enabled, AllowSignUp: o.AllowSignUp, DefaultRoles: o.DefaultRoles, AllowedDomains: o.AllowedDomains,
			ButtonLabel: o.ButtonLabel, LinkByEmail: o.LinkByEmail, EmailTrust: o.EmailTrust, SAML: m,
		})
	}
	return out
}

func (v *validator) settings(path string, s rawSettings) directory.Settings {
	v.unsupported(path, "password_min_length", s.PasswordMinLength)
	v.unsupported(path, "access_token_ttl", s.AccessTokenTTL)
	out := directory.DefaultSettings
	out.Branding = directory.Branding{PageTitle: s.PageTitle, Logo: s.Logo, DefaultLocale: i18n.Default}
	if len(s.TokenMetadataClaims) > 0 {
		out.TokenMetadataClaims = slices.Clone(s.TokenMetadataClaims)
	}
	if s.MFA != nil {
		v.check(path+".mfa", directory.ValidMFAPolicy(directory.MFAPolicy(*s.MFA)))
		out.MFA = directory.MFAPolicy(*s.MFA)
	}
	if s.SecurityNotices != nil {
		v.check(path+".security_notices", directory.ValidNoticePolicy(directory.NoticePolicy(*s.SecurityNotices)))
		out.SecurityNotices = directory.NoticePolicy(*s.SecurityNotices)
	}
	if s.AccountPage != nil {
		v.check(path+".account_page", directory.ValidAccountPagePolicy(directory.AccountPagePolicy(*s.AccountPage)))
		out.AccountPage = directory.AccountPagePolicy(*s.AccountPage)
	}
	if s.TokenClaims != nil {
		v.check(path+".token_claims", directory.ValidTokenClaimsPolicy(directory.TokenClaimsPolicy(*s.TokenClaims)))
		out.TokenClaims = directory.TokenClaimsPolicy(*s.TokenClaims)
	}
	if s.PersonalAccessTokens != nil {
		v.check(path+".personal_access_tokens", directory.ValidPersonalTokenPolicy(directory.PersonalTokenPolicy(*s.PersonalAccessTokens)))
		out.PersonalTokens = directory.PersonalTokenPolicy(*s.PersonalAccessTokens)
	}
	if s.PersonalAccessTokenMaxDays != nil {
		out.PersonalTokenMaxDays = s.PersonalAccessTokenMaxDays
	}
	if s.PersonalAccessTokenPasswordChange != nil {
		v.check(path+".personal_access_token_password_change", directory.ValidPersonalTokenPasswordPolicy(directory.PersonalTokenPasswordPolicy(*s.PersonalAccessTokenPasswordChange)))
		out.PersonalTokenPasswordChange = directory.PersonalTokenPasswordPolicy(*s.PersonalAccessTokenPasswordChange)
	}
	if s.SuspiciousSignIn != nil {
		v.check(path+".suspicious_sign_in", directory.ValidSuspiciousSignInPolicy(directory.SuspiciousSignInPolicy(*s.SuspiciousSignIn)))
		out.SuspiciousSignIn = directory.SuspiciousSignInPolicy(*s.SuspiciousSignIn)
	}
	if s.DefaultLocale != nil {
		if !i18n.Valid(*s.DefaultLocale) {
			v.check(path+".default_locale", fmt.Errorf("default_locale is one of %s", strings.Join(i18n.Supported(), ", ")))
		} else {
			out.DefaultLocale = *s.DefaultLocale
		}
	}
	if s.SCIMEmailVerified != nil {
		v.check(path+".scim_email_verified", directory.ValidSCIMEmailVerifiedPolicy(directory.SCIMEmailVerifiedPolicy(*s.SCIMEmailVerified)))
		out.SCIMEmailVerified = directory.SCIMEmailVerifiedPolicy(*s.SCIMEmailVerified)
	}
	for _, f := range []struct {
		key string
		raw *string
		to  *time.Duration
	}{{"refresh_token_idle_ttl", s.RefreshIdle, &out.RefreshIdle}, {"refresh_token_max_ttl", s.RefreshMax, &out.RefreshMax},
		{"sso_session_idle_ttl", s.SSOIdle, &out.SSOIdle}, {"sso_session_max_ttl", s.SSOMax, &out.SSOMax},
		{"invitation_ttl", s.Invitation, &out.InvitationTTL}} {
		if f.raw == nil {
			continue
		}
		d, err := parseDuration(*f.raw)
		if err != nil {
			v.add(path+"."+f.key, "%v", err)
			continue
		}
		*f.to = d
	}
	if s.Invitation != nil {
		// Zero means the default elsewhere, which is not what the file says.
		v.check(path+".invitation_ttl", directory.ValidInvitationTTL(out.InvitationTTL))
	}
	v.check(path, out.Validate())
	return out
}

func (v *validator) clients(path, tenant string, raws []rawClient) []Client {
	var out []Client
	ids := map[string]bool{}
	public := map[string]bool{}
	for _, c := range raws {
		public[c.ID] = c.Public
	}
	for i, c := range raws {
		cpath := fmt.Sprintf("%s[%d] (%s)", path, i, c.ID)
		client := directory.Client{
			ID: c.ID, Name: c.Name, Audience: c.Audience, Grants: c.Grants,
			Public: c.Public, ManagementAPI: c.ManagementAPI, Disabled: c.Disabled,
			RedirectURIs: c.RedirectURIs, PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, Scopes: c.Scopes,
			LoginURL: c.LoginURL, LoginClient: c.LoginClient,
			BackchannelLogoutURI: c.BackchannelLogoutURI, BackchannelLogoutSessionRequired: c.BackchannelLogoutSessionRequired,
			RequireConsent: c.RequireConsent,
		}
		if err := client.ValidateIn(tenant); err != nil {
			v.check(cpath, err)
		} else if isPublic, inFile := public[c.LoginClient]; inFile && isPublic {
			// A login client that the file does not define is checked when it is applied.
			v.add(cpath+".login_client", "%q is a public client: a login client must be confidential", c.LoginClient)
		}
		if ids[c.ID] {
			v.add(cpath, "the id is used twice")
		}
		ids[c.ID] = true
		for _, r := range c.Roles {
			v.check(cpath+".roles", directory.ValidateRole(directory.Role{ID: r}))
		}
		if dup := duplicate(c.Roles); dup != "" {
			v.add(cpath, "the role %q is listed twice", dup)
		}
		out = append(out, Client{Client: client, Secrets: v.secrets(cpath, c), Roles: slices.Clone(c.Roles), Adopt: c.Adopt})
	}
	return out
}

// secrets returns the secrets of a client. A confidential client has one or two,
// a public client none. The values are never part of an error.
func (v *validator) secrets(path string, c rawClient) []Secret {
	var values []string
	switch {
	case c.Secret != nil && c.Secrets != nil:
		v.add(path, "use secret or secrets, not both")
	case c.Secret != nil:
		values = []string{*c.Secret}
	default:
		values = c.Secrets
	}
	switch {
	case c.Public && len(values) > 0:
		v.add(path, "a public client has no secret")
		return nil
	case !c.Public && len(values) == 0:
		v.add(path, "a client needs a secret: use secret, or secrets while rotating, or make the client public")
		return nil
	case len(values) > 2:
		v.add(path, "a client has at most two secrets")
		return nil
	}
	out := make([]Secret, len(values))
	for i, s := range values {
		v.check(fmt.Sprintf("%s.secret #%d", path, i+1), directory.ValidateSecret(s))
		out[i] = Secret(s)
	}
	if len(values) == 2 && values[0] == values[1] {
		v.add(path, "the two secrets are the same")
	}
	return out
}

func checkName(name string) error {
	return directory.Client{ID: "x", Name: name}.Validate()
}

func duplicate(list []string) string {
	seen := map[string]bool{}
	for _, s := range list {
		if seen[s] {
			return s
		}
		seen[s] = true
	}
	return ""
}

var days = regexp.MustCompile(`^(\d+)d$`)

// parseDuration reads a lifetime such as 10m, 24h or 14d. Go has no unit for days.
func parseDuration(s string) (time.Duration, error) {
	if m := days.FindStringSubmatch(s); m != nil {
		n, err := strconv.ParseInt(m[1], 10, 32)
		if err != nil {
			return 0, fmt.Errorf("%q is not a duration such as 10m, 24h or 14d", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%q is not a duration such as 10m, 24h or 14d", s)
	}
	return d, nil
}
