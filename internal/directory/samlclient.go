package directory

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/saml"

	"github.com/tugrahq/tugra/internal/db/dbgen"
)

// The limits of a SAML client (see docs/decisions.md, "SAML identity provider").
const (
	// MaxSAMLClients is how many SAML clients a tenant may have.
	MaxSAMLClients = 50
	// MaxSAMLACS is how many assertion consumer service addresses one has.
	MaxSAMLACS = 5
	// MaxSAMLAttributes is how many attributes a mapping releases.
	MaxSAMLAttributes = 20
	// MaxSAMLRequiredRoles is how many roles one SAML client names.
	MaxSAMLRequiredRoles = 20
	// MaxSAMLCertificates is how many request signing certificates one has.
	MaxSAMLCertificates = 5
	// MaxSAMLEntityID and MaxSAMLURL are the longest entity id and address.
	MaxSAMLEntityID = 512
	MaxSAMLURL      = 1024
	// DefaultSAMLSessionSeconds is the longest session that an assertion names
	// (SessionNotOnOrAfter), 8 hours; MinSAMLSessionSeconds and
	// MaxSAMLSessionSeconds are the bounds of the per-client value.
	DefaultSAMLSessionSeconds = 8 * 3600
	MinSAMLSessionSeconds     = 300
	MaxSAMLSessionSeconds     = 24 * 3600
	maxSAMLAttributeName      = 255
	maxSAMLMetadataKey        = 64
)

// The values of the name identifier and signing settings.
const (
	NameIDPersistent = "persistent"
	NameIDEmail      = "emailAddress"
	SignAssertion    = "assertion"
	SignResponse     = "response"
	SignBoth         = "both"
)

// The sources of an attribute that a SAML client may map.
const (
	AttrEmail         = "email"
	AttrEmailVerified = "email_verified"
	AttrName          = "name"
	AttrUsername      = "username"
	AttrRoles         = "roles"
	attrMetadata      = "metadata."
)

var (
	metadataKey = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	// ErrTooManySAMLClients reports a tenant that has the most it may.
	ErrTooManySAMLClients = fmt.Errorf("%w: a tenant has at most %d SAML clients", ErrInvalid, MaxSAMLClients)
)

// SAMLAttribute maps one value of a user to an attribute of an assertion. The
// name is chosen by the operator because every application reads a different one.
type SAMLAttribute struct {
	// Source is email, email_verified, name, username, roles or metadata.<key>.
	Source string `json:"source"`
	// Name is the attribute name, FriendlyName an optional label.
	Name         string `json:"name"`
	FriendlyName string `json:"friendly_name,omitempty"`
	// Format is basic or uri: the NameFormat of the attribute.
	Format string `json:"format"`
}

// SAMLClient is an application that signs in with SAML 2.0, registered as a
// client of kind saml. It has an id, a name and the disabled flag of every
// client; the rest is what the application is and where its answers go.
type SAMLClient struct {
	ID, Name string
	Disabled bool
	// EntityID is the Issuer of the application's requests, and the Audience of
	// the assertions.
	EntityID string
	// ACSURLs are the only addresses that a response goes to (POST binding);
	// DefaultACS is the one that is used when the request names none.
	ACSURLs    []string
	DefaultACS string
	// NameIDFormat is NameIDPersistent or NameIDEmail. Sign says what is signed.
	NameIDFormat, Sign string
	Attributes         []SAMLAttribute
	// RequiredRoles are role ids, any one of which the user needs; none means
	// every active user of the tenant.
	RequiredRoles []string
	// RequireSignedRequests asks for the signature of the redirect binding.
	// Certificates (base64 DER) are the ones that verify it.
	RequireSignedRequests bool
	Certificates          []string
	// SessionSeconds is the longest SessionNotOnOrAfter of an assertion.
	SessionSeconds int
	// MetadataURL is where the metadata was fetched from, MetadataReadAt when it
	// was read. Nothing refreshes it by itself.
	MetadataURL    string
	MetadataReadAt time.Time
}

// SAMLOptions are the installation rules of the checks.
type SAMLOptions struct {
	// AllowLoopbackHTTP allows an http address for localhost and 127.0.0.1, for
	// tests.
	AllowLoopbackHTTP bool
}

// Normalized returns the client as it is stored: defaults set, lists sorted
// and without duplicates. It fails for a client that is not valid.
func (c SAMLClient) Normalized(o SAMLOptions) (SAMLClient, error) {
	if !roleID.MatchString(c.ID) || c.ID == ManagementAudience {
		return c, fmt.Errorf("%w: client id %q: 1 to 64 lower case letters, digits and inner _.-, and not %q", ErrInvalid, c.ID, ManagementAudience)
	}
	if utf8.RuneCountInString(c.Name) > maxName || strings.ContainsFunc(c.Name, unicode.IsControl) || !utf8.ValidString(c.Name) {
		return c, fmt.Errorf("%w: the name has more than %d characters or contains control characters", ErrInvalid, maxName)
	}
	if err := checkSAMLText("entity_id", c.EntityID, MaxSAMLEntityID); err != nil {
		return c, err
	}
	if len(c.ACSURLs) == 0 || len(c.ACSURLs) > MaxSAMLACS {
		return c, fmt.Errorf("%w: acs_urls: 1 to %d addresses", ErrInvalid, MaxSAMLACS)
	}
	c.ACSURLs = slices.Clone(c.ACSURLs)
	for _, u := range c.ACSURLs {
		if err := CheckSAMLACS(u, o.AllowLoopbackHTTP); err != nil {
			return c, err
		}
	}
	slices.Sort(c.ACSURLs)
	c.ACSURLs = slices.Compact(c.ACSURLs)
	if c.DefaultACS == "" && len(c.ACSURLs) == 1 {
		c.DefaultACS = c.ACSURLs[0]
	}
	if !slices.Contains(c.ACSURLs, c.DefaultACS) {
		return c, fmt.Errorf("%w: default_acs has to be one of acs_urls", ErrInvalid)
	}
	switch c.NameIDFormat {
	case "":
		c.NameIDFormat = NameIDPersistent
	case NameIDPersistent, NameIDEmail:
	default:
		return c, fmt.Errorf("%w: name_id_format is persistent or emailAddress", ErrInvalid)
	}
	switch c.Sign {
	case "":
		c.Sign = SignAssertion
	case SignAssertion, SignResponse, SignBoth:
	default:
		return c, fmt.Errorf("%w: sign is assertion, response or both", ErrInvalid)
	}
	if len(c.Attributes) > MaxSAMLAttributes {
		return c, fmt.Errorf("%w: at most %d attributes", ErrInvalid, MaxSAMLAttributes)
	}
	seen := map[string]bool{}
	for i, a := range c.Attributes {
		if err := a.validate(); err != nil {
			return c, err
		}
		if seen[a.Name] {
			return c, fmt.Errorf("%w: attribute name %q is used twice", ErrInvalid, a.Name)
		}
		seen[a.Name] = true
		if c.Attributes[i].Format == "" {
			c.Attributes[i].Format = "basic"
		}
	}
	if c.Attributes == nil {
		c.Attributes = []SAMLAttribute{}
	}
	c.RequiredRoles = slices.Compact(slices.Sorted(slices.Values(c.RequiredRoles)))
	if len(c.RequiredRoles) > MaxSAMLRequiredRoles {
		return c, fmt.Errorf("%w: at most %d required_roles", ErrInvalid, MaxSAMLRequiredRoles)
	}
	for _, r := range c.RequiredRoles {
		if !roleID.MatchString(r) {
			return c, fmt.Errorf("%w: required_roles: %q is not a role id", ErrInvalid, r)
		}
	}
	if c.RequiredRoles == nil {
		c.RequiredRoles = []string{}
	}
	c.Certificates = slices.Compact(slices.Sorted(slices.Values(c.Certificates)))
	if len(c.Certificates) > MaxSAMLCertificates {
		return c, fmt.Errorf("%w: at most %d certificates", ErrInvalid, MaxSAMLCertificates)
	}
	for _, cert := range c.Certificates {
		der, err := base64.StdEncoding.DecodeString(cert)
		if err != nil {
			return c, fmt.Errorf("%w: a certificate is not base64", ErrInvalid)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return c, fmt.Errorf("%w: a certificate is not a certificate", ErrInvalid)
		}
		if saml.WeakKey(parsed) {
			return c, fmt.Errorf("%w: a certificate has an RSA key under %d bits", ErrInvalid, saml.MinRSABits)
		}
	}
	if c.Certificates == nil {
		c.Certificates = []string{}
	}
	if c.RequireSignedRequests && len(c.Certificates) == 0 {
		return c, fmt.Errorf("%w: require_signed_requests needs a signing certificate", ErrInvalid)
	}
	if c.SessionSeconds == 0 {
		c.SessionSeconds = DefaultSAMLSessionSeconds
	}
	if c.SessionSeconds < MinSAMLSessionSeconds || c.SessionSeconds > MaxSAMLSessionSeconds {
		return c, fmt.Errorf("%w: session_seconds is %d to %d", ErrInvalid, MinSAMLSessionSeconds, MaxSAMLSessionSeconds)
	}
	if len(c.MetadataURL) > MaxSAMLURL {
		return c, fmt.Errorf("%w: metadata_url is too long", ErrInvalid)
	}
	return c, nil
}

func (a SAMLAttribute) validate() error {
	switch a.Source {
	case AttrEmail, AttrEmailVerified, AttrName, AttrUsername, AttrRoles:
	default:
		key, ok := strings.CutPrefix(a.Source, attrMetadata)
		if !ok || !metadataKey.MatchString(key) || len(key) > maxSAMLMetadataKey {
			return fmt.Errorf("%w: attribute source %q is email, email_verified, name, username, roles or metadata.<key>", ErrInvalid, a.Source)
		}
	}
	if a.Name == "" || checkSAMLText("attribute name", a.Name, maxSAMLAttributeName) != nil {
		return fmt.Errorf("%w: an attribute needs a name of 1 to %d characters, without spaces or control characters", ErrInvalid, maxSAMLAttributeName)
	}
	if a.FriendlyName != "" && (len(a.FriendlyName) > maxSAMLAttributeName || strings.ContainsFunc(a.FriendlyName, unicode.IsControl) || !utf8.ValidString(a.FriendlyName)) {
		return fmt.Errorf("%w: friendly_name has control characters or is too long", ErrInvalid)
	}
	if a.Format != "" && a.Format != "basic" && a.Format != "uri" {
		return fmt.Errorf("%w: attribute format is basic or uri", ErrInvalid)
	}
	return nil
}

// checkSAMLText refuses an identifier that has spaces, control characters or
// invalid UTF-8, or is longer than max bytes.
func checkSAMLText(what, v string, max int) error {
	if v == "" || len(v) > max || !utf8.ValidString(v) || strings.ContainsFunc(v, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return fmt.Errorf("%w: %s: 1 to %d bytes, without spaces or control characters", ErrInvalid, what, max)
	}
	return nil
}

// CheckSAMLACS checks the form of an assertion consumer service address: https,
// or http for localhost and 127.0.0.1 if allowed, with a host, no user info and
// no fragment.
func CheckSAMLACS(raw string, allowLoopbackHTTP bool) error {
	bad := fmt.Errorf("%w: an assertion consumer service address is an https address without user info or fragment", ErrInvalid)
	if raw == "" || len(raw) > MaxSAMLURL || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '\\' }) {
		return bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return bad
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowLoopbackHTTP && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1") {
			return nil
		}
	}
	return bad
}

func samlClientOf(id, name string, disabled bool, r samlRow) (SAMLClient, error) {
	c := SAMLClient{
		ID: id, Name: name, Disabled: disabled, EntityID: r.entityID, ACSURLs: r.acs, DefaultACS: r.defaultACS,
		NameIDFormat: r.nameID, Sign: r.sign, RequiredRoles: r.roles, RequireSignedRequests: r.signed,
		Certificates: r.certs, SessionSeconds: int(r.session), MetadataURL: r.metadataURL,
	}
	if r.read.Valid {
		c.MetadataReadAt = r.read.Time
	}
	if err := json.Unmarshal(r.attributes, &c.Attributes); err != nil {
		return SAMLClient{}, fmt.Errorf("the attribute map of SAML client %s: %w", id, err)
	}
	if c.Attributes == nil {
		c.Attributes = []SAMLAttribute{}
	}
	return c, nil
}

type samlRow struct {
	entityID, defaultACS, nameID, sign, metadataURL string
	acs, roles, certs                               []string
	attributes                                      []byte
	signed                                          bool
	session                                         int32
	read                                            pgtype.Timestamptz
}

// CreateSAMLClient registers a SAML client, with the row of the client and the
// row of its settings in one transaction. The roles it names have to exist.
func CreateSAMLClient(ctx context.Context, pool *pgxpool.Pool, tenantID string, c SAMLClient, o SAMLOptions) error {
	c, err := c.Normalized(o)
	if err != nil {
		return err
	}
	if tenantID == SystemTenant {
		return fmt.Errorf("%w: the system realm has no SAML clients", ErrInvalid)
	}
	return created(pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.AllowSAMLWrite(ctx); err != nil {
			return err
		}
		if err := q.LockSAMLClients(ctx, tenantID); err != nil {
			return err
		}
		n, err := q.CountSAMLClients(ctx, tenantID)
		if err != nil {
			return err
		}
		if n >= MaxSAMLClients {
			return ErrTooManySAMLClients
		}
		if err := samlRolesExist(ctx, q, tenantID, c.RequiredRoles); err != nil {
			return err
		}
		if err := q.CreateSAMLClientRow(ctx, dbgen.CreateSAMLClientRowParams{TenantID: tenantID, ID: c.ID, Name: c.Name, Disabled: c.Disabled}); err != nil {
			return err
		}
		return q.CreateSAMLClient(ctx, createSAMLParams(tenantID, c))
	}))
}

func createSAMLParams(tenantID string, c SAMLClient) dbgen.CreateSAMLClientParams {
	attrs, _ := json.Marshal(c.Attributes) // plain strings: cannot fail
	return dbgen.CreateSAMLClientParams{
		TenantID: tenantID, ClientID: c.ID, EntityID: c.EntityID, AcsUrls: c.ACSURLs, DefaultAcs: c.DefaultACS,
		NameIDFormat: c.NameIDFormat, Sign: c.Sign, AttributeMap: attrs, RequiredRoles: c.RequiredRoles,
		RequireSignedRequests: c.RequireSignedRequests, Certificates: c.Certificates, SessionSeconds: int32(c.SessionSeconds),
		MetadataUrl: c.MetadataURL, MetadataReadAt: pgtype.Timestamptz{Time: c.MetadataReadAt, Valid: !c.MetadataReadAt.IsZero()},
	}
}

// UpdateSAMLClient replaces the settings of a SAML client.
func UpdateSAMLClient(ctx context.Context, pool *pgxpool.Pool, tenantID string, c SAMLClient, o SAMLOptions) error {
	c, err := c.Normalized(o)
	if err != nil {
		return err
	}
	err = mutate(ctx, pool, tenantID, KindClient, c.ID, func(q *dbgen.Queries) error {
		if err := q.AllowSAMLWrite(ctx); err != nil {
			return err
		}
		if err := samlRolesExist(ctx, q, tenantID, c.RequiredRoles); err != nil {
			return err
		}
		if err := affected(q.UpdateSAMLClientRow(ctx, dbgen.UpdateSAMLClientRowParams{TenantID: tenantID, ID: c.ID, Name: c.Name, Disabled: c.Disabled})); err != nil {
			return err
		}
		p := createSAMLParams(tenantID, c)
		return affected(q.UpdateSAMLClient(ctx, dbgen.UpdateSAMLClientParams{
			TenantID: p.TenantID, ClientID: p.ClientID, EntityID: p.EntityID, AcsUrls: p.AcsUrls, DefaultAcs: p.DefaultAcs,
			NameIDFormat: p.NameIDFormat, Sign: p.Sign, AttributeMap: p.AttributeMap, RequiredRoles: p.RequiredRoles,
			RequireSignedRequests: p.RequireSignedRequests, Certificates: p.Certificates, SessionSeconds: p.SessionSeconds,
			MetadataUrl: p.MetadataUrl, MetadataReadAt: p.MetadataReadAt,
		}))
	})
	if errors.Is(err, ErrIdentifierTaken) {
		return ErrExists
	}
	return err
}

// DeleteSAMLClient removes a SAML client with its settings.
func DeleteSAMLClient(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) error {
	return mutate(ctx, pool, tenantID, KindClient, id, func(q *dbgen.Queries) error {
		if err := q.AllowSAMLWrite(ctx); err != nil {
			return err
		}
		return affected(q.DeleteSAMLClientRow(ctx, dbgen.DeleteSAMLClientRowParams{TenantID: tenantID, ID: id}))
	})
}

// GetSAMLClient returns a SAML client of the tenant, or ErrNotFound for an id
// that is no client or a client of another kind.
func GetSAMLClient(ctx context.Context, pool *pgxpool.Pool, tenantID, id string) (SAMLClient, error) {
	r, err := dbgen.New(pool).GetSAMLClient(ctx, dbgen.GetSAMLClientParams{TenantID: tenantID, ID: id})
	if err != nil {
		return SAMLClient{}, translate(err)
	}
	return samlClientOf(r.ID, r.Name, r.Disabled, samlRow{
		entityID: r.EntityID, defaultACS: r.DefaultAcs, nameID: r.NameIDFormat, sign: r.Sign, metadataURL: r.MetadataUrl,
		acs: r.AcsUrls, roles: r.RequiredRoles, certs: r.Certificates, attributes: r.AttributeMap,
		signed: r.RequireSignedRequests, session: r.SessionSeconds, read: r.MetadataReadAt,
	})
}

// ListSAMLClients returns up to limit SAML clients after the client id after.
func ListSAMLClients(ctx context.Context, pool *pgxpool.Pool, tenantID, after string, limit int) ([]SAMLClient, error) {
	rows, err := dbgen.New(pool).ListSAMLClients(ctx, dbgen.ListSAMLClientsParams{TenantID: tenantID, After: after, MaxRows: int32(limit)})
	if err != nil {
		return nil, err
	}
	out := make([]SAMLClient, len(rows))
	for i, r := range rows {
		out[i], err = samlClientOf(r.ID, r.Name, r.Disabled, samlRow{
			entityID: r.EntityID, defaultACS: r.DefaultAcs, nameID: r.NameIDFormat, sign: r.Sign, metadataURL: r.MetadataUrl,
			acs: r.AcsUrls, roles: r.RequiredRoles, certs: r.Certificates, attributes: r.AttributeMap,
			signed: r.RequireSignedRequests, session: r.SessionSeconds, read: r.MetadataReadAt,
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// samlRolesExist fails if a role that a SAML client names does not exist.
func samlRolesExist(ctx context.Context, q *dbgen.Queries, tenantID string, roles []string) error {
	if len(roles) == 0 {
		return nil
	}
	n, err := q.SAMLClientRolesExist(ctx, dbgen.SAMLClientRolesExistParams{TenantID: tenantID, Ids: roles})
	if err != nil {
		return err
	}
	if int(n) != len(roles) {
		return fmt.Errorf("%w: required_roles: a role does not exist", ErrInvalid)
	}
	return nil
}

// ErrNameIDTaken means that the name identifier that would be released to an
// application belongs to another user of it already.
var ErrNameIDTaken = errors.New("directory: the name identifier is used by another user of the application")

// SAMLNameID returns the name identifier that an application gets for a user as
// an email address. The first one that was released is kept: an address that
// changes later, or that goes to another person, does not change who the
// application thinks the user is. A candidate that another user of the
// application has got is ErrNameIDTaken.
func SAMLNameID(ctx context.Context, pool *pgxpool.Pool, tenant, client string, user pgtype.UUID, candidate string) (string, error) {
	got, err := dbgen.New(pool).RecordSAMLNameID(ctx, dbgen.RecordSAMLNameIDParams{TenantID: tenant, ClientID: client, UserID: user, NameID: candidate})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return "", ErrNameIDTaken
	}
	return got, err
}
