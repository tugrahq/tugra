package samlidp

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/saml"
)

// Path is where the pages of the identity provider are, below the issuer:
// Path/<client>/sso and Path/<client>/idp-metadata. The entity id of Tugra for a
// tenant is the issuer plus EntityIDPath.
const (
	Path         = "/saml"
	EntityIDPath = "/saml/metadata"
)

// EntityID is the issuer of the assertions of the tenant whose issuer is
// issuerURL. It is built from the public URL, never from a request.
func EntityID(issuerURL string) string { return issuerURL + EntityIDPath }

// SSOURL is the single sign-on service of a client.
func SSOURL(issuerURL, client string) string { return issuerURL + Path + "/" + client + "/sso" }

// MetadataFetcher gets metadata from an address. saml.Fetcher is one.
type MetadataFetcher interface {
	Fetch(ctx context.Context, raw string) ([]byte, error)
}

// Service registers the SAML clients of the tenants and describes Tugra to them.
type Service struct {
	Pool    *pgxpool.Pool
	Keys    *Keys
	Fetcher MetadataFetcher
	Options directory.SAMLOptions
	// Now replaces the clock, for tests.
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Registration is what an administrator sends for a client.
type Registration struct {
	directory.SAMLClient
	// MetadataURL is fetched, MetadataXML is read; at most one is set. Either
	// fills in the entity id, the addresses and the certificates, which then
	// may not be given too. Nothing reads the address again by itself: an
	// address that changes at the application changes here by an administrator.
	MetadataURL, MetadataXML string
}

// Change says what a registration changed, for the audit event: a number and
// never a value, so that no address is copied into the log.
type Change struct {
	EntityIDChanged    bool
	ACSAdded, ACSGone  int
	CertificatesChange bool
}

// invalid is an error of the input.
func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", directory.ErrInvalid, fmt.Sprintf(format, a...))
}

// Create registers a client. The first one of a tenant makes the signing key.
func (s *Service) Create(ctx context.Context, tenant string, in Registration) (directory.SAMLClient, error) {
	c, err := s.resolve(ctx, in)
	if err != nil {
		return directory.SAMLClient{}, err
	}
	if _, err := c.Normalized(s.Options); err != nil {
		return directory.SAMLClient{}, err
	}
	if err := s.Keys.Ensure(ctx, tenant); err != nil {
		return directory.SAMLClient{}, err
	}
	if err := directory.CreateSAMLClient(ctx, s.Pool, tenant, c, s.Options); err != nil {
		return directory.SAMLClient{}, err
	}
	return directory.GetSAMLClient(ctx, s.Pool, tenant, c.ID)
}

// Update replaces the settings of a client and says what changed.
func (s *Service) Update(ctx context.Context, tenant string, in Registration) (directory.SAMLClient, Change, error) {
	before, err := directory.GetSAMLClient(ctx, s.Pool, tenant, in.ID)
	if err != nil {
		return directory.SAMLClient{}, Change{}, err
	}
	c, err := s.resolve(ctx, in)
	if err != nil {
		return directory.SAMLClient{}, Change{}, err
	}
	if in.MetadataURL == "" && in.MetadataXML == "" {
		// A change that has no metadata keeps where the metadata came from.
		c.MetadataURL, c.MetadataReadAt = before.MetadataURL, before.MetadataReadAt
	}
	norm, err := c.Normalized(s.Options)
	if err != nil {
		return directory.SAMLClient{}, Change{}, err
	}
	if err := directory.UpdateSAMLClient(ctx, s.Pool, tenant, norm, s.Options); err != nil {
		return directory.SAMLClient{}, Change{}, err
	}
	after, err := directory.GetSAMLClient(ctx, s.Pool, tenant, in.ID)
	return after, diff(before, after), err
}

func diff(a, b directory.SAMLClient) Change {
	ch := Change{EntityIDChanged: a.EntityID != b.EntityID, CertificatesChange: !slices.Equal(a.Certificates, b.Certificates)}
	for _, u := range b.ACSURLs {
		if !slices.Contains(a.ACSURLs, u) {
			ch.ACSAdded++
		}
	}
	for _, u := range a.ACSURLs {
		if !slices.Contains(b.ACSURLs, u) {
			ch.ACSGone++
		}
	}
	return ch
}

// resolve applies the metadata, if there is any, to the registration.
func (s *Service) resolve(ctx context.Context, in Registration) (directory.SAMLClient, error) {
	c := in.SAMLClient
	if in.MetadataURL == "" && in.MetadataXML == "" {
		return c, nil
	}
	if in.MetadataURL != "" && in.MetadataXML != "" {
		return c, invalid("give metadata_url or metadata_xml, not both")
	}
	if c.EntityID != "" || len(c.ACSURLs) > 0 || c.DefaultACS != "" || len(c.Certificates) > 0 {
		return c, invalid("with metadata, entity_id, acs_urls, default_acs and certificates are read from it and are not given")
	}
	doc := []byte(in.MetadataXML)
	if in.MetadataURL != "" {
		if s.Fetcher == nil {
			return c, invalid("metadata_url is not available: give metadata_xml")
		}
		var err error
		if doc, err = s.Fetcher.Fetch(ctx, in.MetadataURL); err != nil {
			return c, invalid("the metadata could not be fetched (%s)", egress.ClassOf(err))
		}
		c.MetadataURL = in.MetadataURL
	}
	now := s.now()
	d, err := saml.ParseSPMetadata(doc, now)
	switch {
	case errors.Is(err, saml.ErrWeakKey):
		return c, invalid("the signing certificates in the metadata have RSA keys under 2048 bits")
	case errors.Is(err, saml.ErrMetadataExpired):
		return c, invalid("the metadata has expired")
	case err != nil:
		return c, invalid("the metadata does not describe a service provider that can be used (a document of one entity, with an SPSSODescriptor and an assertion consumer service with the POST binding)")
	}
	c.EntityID, c.ACSURLs, c.DefaultACS, c.MetadataReadAt = d.EntityID, d.ACSURLs, d.DefaultACS, now
	for _, der := range d.Certificates {
		c.Certificates = append(c.Certificates, base64Std(der))
	}
	return c, nil
}

// Metadata returns the metadata of Tugra for a client, with the certificates
// that are published: the one that signs, the next one, and the retired ones
// within the overlap. A client that does not exist, or is disabled, is
// directory.ErrNotFound.
func (s *Service) Metadata(ctx context.Context, tenant, issuerURL, client string) ([]byte, error) {
	c, err := directory.GetSAMLClient(ctx, s.Pool, tenant, client)
	if err != nil {
		return nil, err
	}
	if c.Disabled {
		return nil, directory.ErrNotFound
	}
	if err := s.Keys.Ensure(ctx, tenant); err != nil {
		return nil, err
	}
	pub, err := s.Keys.Published(ctx, tenant)
	if err != nil {
		return nil, err
	}
	d := saml.IdPDescriptor{EntityID: EntityID(issuerURL), SSOURL: SSOURL(issuerURL, client), WantRequestsSigned: c.RequireSignedRequests}
	for _, k := range pub {
		d.Certificates = append(d.Certificates, k.Certificate)
	}
	return saml.BuildIdPMetadata(d)
}

func base64Std(der []byte) string { return base64.StdEncoding.EncodeToString(der) }
