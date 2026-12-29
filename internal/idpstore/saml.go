package idpstore

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/saml"
)

// TypeSAML is the type of a SAML 2.0 provider. Unlike the other types it does
// not follow from the key: it is chosen when the provider is created and is
// kept in the row, and it never changes.
const TypeSAML = "saml"

const (
	// MaxSAMLProviders is how many SAML providers a tenant may have.
	MaxSAMLProviders = 10
	// MaxAttribute is the longest name of an attribute, in bytes.
	MaxAttribute = 255
	// MetadataMaxAge is how old fetched metadata may get before the next
	// sign-in fetches it again.
	MetadataMaxAge = 12 * time.Hour
	// metadataRetry is how long a failed fetch is not tried again.
	metadataRetry = time.Minute
)

// SAML are the settings of a SAML provider (Config.SAML). The entity id of
// Tugra for the provider is Config.ClientID, the entity id of the identity
// provider is Config.Issuer; both are part of the row, not of this struct.
type SAML struct {
	// MetadataURL is where the metadata of the identity provider is fetched
	// from, when the provider is saved and again every MetadataMaxAge.
	// MetadataXML is a pasted document instead; it is read and not kept. At most
	// one is set. With neither, the stored metadata stays.
	MetadataURL, MetadataXML string
	// EmailAttribute, NameAttribute and SubjectAttribute name the attributes of
	// the assertion that hold the address, the display name and the subject.
	// Empty means the usual names (package saml); the subject is then the name
	// identifier.
	EmailAttribute, NameAttribute, SubjectAttribute string

	// What follows comes from the metadata. It is what Effective returns, and it
	// is ignored by a write: the metadata is read again.
	//
	// SSOURL is the single sign-on service. Certificates are the signing
	// certificates, base64 DER. ValidUntil is the end of the metadata, FetchedAt
	// the time of the fetch or of the save.
	SSOURL       string
	Certificates []string
	ValidUntil   time.Time
	FetchedAt    time.Time
}

// Expired says whether the metadata has run out.
func (s SAML) Expired(now time.Time) bool { return !s.ValidUntil.IsZero() && !now.Before(s.ValidUntil) }

// Parsed returns the signing certificates.
func (s SAML) Parsed() ([]*x509.Certificate, error) {
	out := make([]*x509.Certificate, 0, len(s.Certificates))
	for _, c := range s.Certificates {
		der, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		out = append(out, cert)
	}
	return out, nil
}

// CertInfo describes a signing certificate for display.
type CertInfo struct {
	// Fingerprint is the SHA-256 of the certificate, lower case hex.
	Fingerprint string
	NotAfter    time.Time
}

// certInfo reads the certificates that cannot be shown as they are.
func certInfo(certs []string) []CertInfo {
	out := make([]CertInfo, 0, len(certs))
	for _, c := range certs {
		der, err := base64.StdEncoding.DecodeString(c)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(der)
		info := CertInfo{Fingerprint: hex.EncodeToString(sum[:])}
		if cert, err := x509.ParseCertificate(der); err == nil {
			info.NotAfter = cert.NotAfter
		}
		out = append(out, info)
	}
	return out
}

// MetadataFetcher gets metadata from an address. saml.Fetcher is one.
type MetadataFetcher interface {
	Fetch(ctx context.Context, raw string) ([]byte, error)
	CheckURL(raw string) error
}

// WithSAML gives the store what it needs to fetch the metadata of SAML
// providers. Without it a provider can be given metadata_xml only.
func (s *Store) WithSAML(f MetadataFetcher) *Store {
	s.fetcher = f
	return s
}

// WithClock replaces the clock, for tests.
func (s *Store) WithClock(now func() time.Time) *Store {
	s.now = now
	return s
}

func (s *Store) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

// refreshes keeps the time of the last attempt to fetch metadata, so that a
// broken address costs one request a minute and not one for each sign-in.
type refreshes struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (r *refreshes) allow(key string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil || len(r.last) > 1000 {
		r.last = map[string]time.Time{}
	}
	if at, ok := r.last[key]; ok && now.Sub(at) < metadataRetry {
		return false
	}
	r.last[key] = now
	return true
}

// classWeakKey: the metadata has no signing certificate with a key of
// saml.MinRSABits or more.
const classWeakKey egress.Class = "weak_key"

// ErrMetadata is the failure to get or read the metadata of a provider. The
// class is that of package egress, or bad_response for a document that cannot
// be used. It is never the text of the document.
type ErrMetadata struct{ Class egress.Class }

func (e *ErrMetadata) Error() string { return "idpstore: metadata: " + string(e.Class) }

func metadataFailure(err error) error {
	switch {
	case errors.Is(err, saml.ErrWeakKey):
		return &ErrMetadata{Class: classWeakKey}
	case errors.Is(err, saml.ErrMalformed), errors.Is(err, saml.ErrNotIdP), errors.Is(err, saml.ErrMetadataExpired), errors.Is(err, saml.ErrUnsupported), errors.Is(err, saml.ErrStructure):
		return &ErrMetadata{Class: egress.BadResponse}
	}
	return &ErrMetadata{Class: egress.ClassOf(err)}
}

// readMetadata parses a document.
func readMetadata(doc []byte, now time.Time) (*saml.IdPMetadata, error) {
	m, err := saml.ParseIdPMetadata(doc, now)
	if err != nil {
		return nil, metadataFailure(err)
	}
	return &m, nil
}

// fetchMetadata gets and parses the document at an address.
func (s *Store) fetchMetadata(ctx context.Context, raw string) (*saml.IdPMetadata, error) {
	if s.fetcher == nil {
		return nil, &ErrMetadata{Class: egress.BlockedScheme}
	}
	doc, err := s.fetcher.Fetch(ctx, raw)
	if err != nil {
		return nil, metadataFailure(err)
	}
	return readMetadata(doc, s.clock())
}

// metadataOf returns the metadata that a write gives: the pasted document, or
// the one at the address. It is nil if the write gives none.
func (s *Store) metadataOf(ctx context.Context, c Config) (*saml.IdPMetadata, error) {
	switch {
	case c.SAML == nil:
		return nil, nil
	case c.SAML.MetadataXML != "":
		return readMetadata([]byte(c.SAML.MetadataXML), s.clock())
	case c.SAML.MetadataURL != "":
		return s.fetchMetadata(ctx, c.SAML.MetadataURL)
	}
	return nil, nil
}

// metadataErr turns a failure to get metadata into the error of a write.
func metadataErr(err error) error {
	var m *ErrMetadata
	if errors.As(err, &m) && m.Class == classWeakKey {
		return invalid("the metadata cannot be used: its signing certificates have RSA keys under %d bits", saml.MinRSABits)
	}
	if errors.As(err, &m) {
		return invalid("the metadata cannot be used (%s): check the address or the document", m.Class)
	}
	return err
}

// fill puts the metadata into c. With none, the settings that are stored stay.
func fill(c Config, m *saml.IdPMetadata, old *dbgen.LockIdentityProviderRow, now time.Time) (Config, error) {
	s := *c.SAML
	switch {
	case m != nil:
		s.SSOURL, s.ValidUntil, s.FetchedAt = m.SSOURL, m.ValidUntil, now
		s.Certificates = make([]string, len(m.Certificates))
		for i, der := range m.Certificates {
			s.Certificates[i] = base64.StdEncoding.EncodeToString(der)
		}
		c.Issuer = m.EntityID
		if s.MetadataXML != "" {
			s.MetadataURL = ""
		}
	case old != nil && old.Saml:
		s.MetadataURL, s.SSOURL, s.Certificates = old.SamlMetadataUrl, old.SamlSsoUrl, nonNil(old.SamlCerts)
		s.ValidUntil, s.FetchedAt = old.SamlValidUntil.Time, old.SamlFetchedAt.Time
		c.Issuer = old.Issuer
	default:
		return c, invalid("metadata_url or metadata_xml is required")
	}
	s.MetadataXML = ""
	c.SAML = &s
	return c, nil
}

// checkSAML checks the settings of a SAML provider that are written, before
// the metadata is read.
func checkSAML(c Config) error {
	if !Slug(c.Provider) {
		return invalid("a SAML provider has a slug as its key: 3 to 32 lower case letters, digits and hyphens, a letter first")
	}
	if len(c.ClientSecret) > 0 || c.TeamID != "" || c.KeyID != "" || len(c.PrivateKey) > 0 || len(c.AdditionalClientIDs) > 0 || len(c.Scopes) > 0 {
		return invalid("client_secret, team_id, key_id, private_key, additional_client_ids and scopes are not for a SAML provider")
	}
	if c.Issuer != "" {
		return invalid("issuer is read from the metadata of a SAML provider")
	}
	m := c.SAML
	if m.MetadataURL != "" && m.MetadataXML != "" {
		return invalid("give metadata_url or metadata_xml, not both")
	}
	if len(m.MetadataXML) > saml.MaxMetadata {
		return invalid("metadata_xml is at most %d bytes", saml.MaxMetadata)
	}
	if len(m.MetadataURL) > saml.MaxURL {
		return invalid("metadata_url is at most %d bytes", saml.MaxURL)
	}
	for _, a := range []string{m.EmailAttribute, m.NameAttribute, m.SubjectAttribute} {
		if len(a) > MaxAttribute || !utf8.ValidString(a) || strings.ContainsFunc(a, unicode.IsControl) || a != strings.TrimSpace(a) {
			return invalid("attribute names are at most %d bytes, without control characters and without space at the ends", MaxAttribute)
		}
	}
	return checkLabels(c)
}

// checkSAMLLimits applies the rules that need the database, the same as
// checkGenericLimits for the other generic type: the type of a provider does
// not change, a tenant has at most MaxSAMLProviders of them, and the entity id
// of the identity provider does not change while people have identities there.
func checkSAMLLimits(ctx context.Context, q *dbgen.Queries, tenant string, c Config, old *dbgen.LockIdentityProviderRow) error {
	if old != nil && old.Saml != (c.SAML != nil) {
		return invalid("the type of a provider cannot change: delete it and create it again")
	}
	if c.SAML == nil {
		return nil
	}
	if old == nil {
		n, err := q.CountSAMLIdentityProviders(ctx, tenant)
		if err != nil {
			return err
		}
		if n >= MaxSAMLProviders {
			return invalid("a tenant has at most %d SAML providers", MaxSAMLProviders)
		}
		return nil
	}
	if old.Issuer == c.Issuer {
		return nil
	}
	n, err := q.CountProviderIdentities(ctx, dbgen.CountProviderIdentitiesParams{TenantID: tenant, Provider: c.Provider})
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("%w: the entity id of the identity provider cannot change while people have identities at the provider; create a provider with another slug", directory.ErrExists)
	}
	return nil
}

// metadataForDefine returns the metadata that a configuration file gives. An
// address that was fetched less than MetadataMaxAge ago is not fetched again,
// so that applying the file on every start costs no request.
func (s *Store) metadataForDefine(ctx context.Context, c Config, old *dbgen.LockIdentityProviderRow) (*saml.IdPMetadata, error) {
	if c.SAML != nil && c.SAML.MetadataXML == "" && old != nil && old.Saml && old.SamlMetadataUrl == c.SAML.MetadataURL && old.SamlSsoUrl != "" && old.SamlFetchedAt.Valid &&
		s.clock().Sub(old.SamlFetchedAt.Time) < MetadataMaxAge {
		return nil, nil
	}
	m, err := s.metadataOf(ctx, c)
	var failed *ErrMetadata
	// What an earlier release stored from the same source, with weak keys only,
	// stays: the server starts, the sign-in refuses it and the start warns.
	if errors.As(err, &failed) && failed.Class == classWeakKey && old != nil && old.Saml && old.SamlMetadataUrl == c.SAML.MetadataURL && onlyWeak(old.SamlCerts) {
		return nil, nil
	}
	return m, err
}

// onlyWeak says whether there are stored certificates and none can be used.
func onlyWeak(certs []string) bool {
	parsed, err := SAML{Certificates: certs}.Parsed()
	return err == nil && len(parsed) > 0 && len(saml.StrongCertificates(parsed)) == 0
}

// RefreshSAML fetches the metadata again if it came from an address and is
// older than MetadataMaxAge, or has expired, and stores it. The entity id has to
// be the stored one. It returns the settings as they are afterwards: on any
// failure the stored metadata stays, and the error says what failed. A failed
// attempt is not repeated for a minute.
func (s *Store) RefreshSAML(ctx context.Context, tenant string, c Config) (Config, error) {
	if c.SAML == nil || c.SAML.MetadataURL == "" {
		return c, nil
	}
	now := s.clock()
	if now.Sub(c.SAML.FetchedAt) < MetadataMaxAge && !c.SAML.Expired(now) {
		return c, nil
	}
	if !s.attempts.allow(tenant+"/"+c.Provider, now) {
		return c, &ErrMetadata{Class: egress.Unreachable}
	}
	return s.reload(ctx, tenant, c)
}

// TestSAML fetches the metadata at the stored address now and stores it. It
// has the errors of RefreshSAML.
func (s *Store) TestSAML(ctx context.Context, tenant string, c Config) (Config, error) {
	if c.SAML == nil || c.SAML.MetadataURL == "" {
		return c, invalid("the provider has metadata that was pasted: there is no address to fetch")
	}
	return s.reload(ctx, tenant, c)
}

func (s *Store) reload(ctx context.Context, tenant string, c Config) (Config, error) {
	m, err := s.fetchMetadata(ctx, c.SAML.MetadataURL)
	if err != nil {
		return c, err
	}
	if m.EntityID != c.Issuer {
		// An identity belongs to the entity that vouched for it: a document that
		// names another one is not this provider any more.
		return c, &ErrMetadata{Class: egress.BadResponse}
	}
	next, err := fill(c, m, nil, s.clock())
	if err != nil {
		return c, err
	}
	n, err := dbgen.New(s.pool).SetSAMLMetadata(ctx, dbgen.SetSAMLMetadataParams{
		TenantID: tenant, Provider: c.Provider, Issuer: c.Issuer, SamlSsoUrl: next.SAML.SSOURL, SamlCerts: next.SAML.Certificates,
		SamlValidUntil: timestamptz(next.SAML.ValidUntil), SamlFetchedAt: timestamptz(next.SAML.FetchedAt),
	})
	if err != nil {
		return c, err
	}
	if n == 0 {
		return c, directory.ErrNotFound
	}
	return next, nil
}

// PurgeAssertions deletes the records of assertions that have expired.
func (s *Store) PurgeAssertions(ctx context.Context) error {
	_, err := dbgen.New(s.pool).PurgeSAMLAssertions(ctx)
	return err
}

// UseAssertion records the use of an assertion. It returns false if it was
// used before: the response is a replay. id is the ID of the assertion, issuer
// the entity id that vouched for it; expires is when it stops being valid,
// after which the record is of no use.
func (s *Store) UseAssertion(ctx context.Context, tenant, provider, issuer, id string, expires time.Time) (bool, error) {
	sum := sha256.Sum256([]byte(issuer + "\x1f" + id))
	n, err := dbgen.New(s.pool).RecordSAMLAssertion(ctx, dbgen.RecordSAMLAssertionParams{
		TenantID: tenant, Provider: provider, AssertionHash: sum[:], ExpiresAt: timestamptz(expires),
	})
	return n == 1, err
}

func timestamptz(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t, Valid: !t.IsZero()}
}

// sameSAML says whether the row holds the settings m, apart from the time of
// the fetch.
func sameSAML(old *dbgen.LockIdentityProviderRow, m *SAML) bool {
	return old.SamlMetadataUrl == m.MetadataURL && old.SamlSsoUrl == m.SSOURL && slices.Equal(nonNil(old.SamlCerts), nonNil(m.Certificates)) &&
		old.SamlValidUntil.Time.Equal(m.ValidUntil) && old.SamlEmailAttr == m.EmailAttribute && old.SamlNameAttr == m.NameAttribute &&
		old.SamlSubjectAttr == m.SubjectAttribute
}
