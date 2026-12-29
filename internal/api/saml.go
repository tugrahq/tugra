package api

import (
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"strings"
	"time"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/samlidp"
)

// The value rules of the SAML clients (see rules.go).
func init() {
	maps.Copy(rules, map[string]map[string]any{
		"saml_entity_id": {"minLength": 1, "maxLength": directory.MaxSAMLEntityID, "pattern": `^[\x21-\x7e]+$`},
		"saml_url":       {"minLength": 1, "maxLength": directory.MaxSAMLURL, "pattern": `^https?://[\x21-\x7e]+$`},
		"saml_acs":       {"maxItems": directory.MaxSAMLACS, "uniqueItems": true},
		"saml_attr_name": {"minLength": 1, "maxLength": 255, "pattern": `^[\x21-\x7e]+$`},
		"saml_attrs":     {"maxItems": directory.MaxSAMLAttributes},
		"saml_roles":     {"maxItems": directory.MaxSAMLRequiredRoles, "uniqueItems": true},
		"saml_certs":     {"maxItems": directory.MaxSAMLCertificates, "uniqueItems": true},
		"saml_pem":       {"maxLength": 16384, "pattern": pemPattern},
		"saml_session":   {"minimum": 0, "maximum": directory.MaxSAMLSessionSeconds},
		"saml_xml":       {"maxLength": 262144},
		"saml_days":      {"minimum": 0, "maximum": samlidp.MaxPublishDays},
	})
}

type samlAttributeBody struct {
	Source       string `json:"source" doc:"email, email_verified, name, username, roles (the role ids of the user, many values) or metadata.<key>"`
	Name         string `json:"name" doc:"the name of the attribute in the assertion; each application reads another one (mail, email, a claim address, an OID)" rule:"saml_attr_name"`
	FriendlyName string `json:"friendly_name,omitempty" doc:"an optional label"`
	Format       string `json:"format,omitempty" enum:"basic,uri" doc:"the NameFormat of the attribute; basic if left out"`
}

type samlClientBody struct {
	ID                    string              `json:"id"`
	Name                  string              `json:"name,omitempty"`
	Disabled              bool                `json:"disabled" doc:"an application that is turned off is unknown to the single sign-on service and to the metadata"`
	EntityID              string              `json:"entity_id" doc:"what the application calls itself (the Issuer of its requests, the Audience of its assertions)"`
	ACSURLs               []string            `json:"acs_urls" doc:"the only addresses that a response is sent to, POST binding; https; at most 5"`
	DefaultACS            string              `json:"default_acs" doc:"one of acs_urls, used when the request names none"`
	NameIDFormat          string              `json:"name_id_format" enum:"persistent,emailAddress" doc:"persistent is the id of the user; emailAddress is the address, which has to be verified"`
	Sign                  string              `json:"sign" enum:"assertion,response,both" doc:"what is signed; with both the assertion is signed first, then the response"`
	Attributes            []samlAttributeBody `json:"attributes" doc:"what is released besides the name identifier; nothing if empty"`
	RequiredRoles         []string            `json:"required_roles" doc:"role ids; the user needs any one; every active user if empty; checked at every sign-in"`
	RequireSignedRequests bool                `json:"require_signed_requests" doc:"the request has to be signed (HTTP-Redirect signature), with one of certificates"`
	Certificates          []string            `json:"certificates" doc:"PEM certificates of the application that verify its signed requests; an RSA key has at least 2048 bits"`
	SessionSeconds        int                 `json:"session_seconds" doc:"the longest SessionNotOnOrAfter of an assertion, in seconds"`
	MetadataURL           string              `json:"metadata_url,omitempty" doc:"where the metadata was fetched from; it is not fetched again by itself"`
	MetadataReadAt        string              `json:"metadata_read_at,omitempty" doc:"when the metadata was read"`
	Locked                bool                `json:"locked" doc:"the configuration file defines the client, so it cannot be changed or deleted here"`
	IdPEntityID           string              `json:"idp_entity_id" doc:"the entity id of Tugra for this tenant: the Issuer of the assertions"`
	IdPSSOURL             string              `json:"idp_sso_url" doc:"the single sign-on service of Tugra for this application; HTTP-Redirect binding only"`
	IdPMetadataURL        string              `json:"idp_metadata_url" doc:"the metadata of Tugra for this application, with the certificates"`
}

type samlClientList struct {
	Items []samlClientBody `json:"items"`
	Next  string           `json:"next,omitempty"`
}

type samlClientInput struct {
	Name                  string              `json:"name,omitempty" rule:"name"`
	Disabled              bool                `json:"disabled,omitempty"`
	MetadataURL           string              `json:"metadata_url,omitempty" doc:"fetched once, now, through the egress rules of the installation; it fills entity_id, acs_urls, default_acs and certificates, which are then not given. Nothing fetches it again: a change at the application is a new request here" rule:"saml_url"`
	MetadataXML           string              `json:"metadata_xml,omitempty" doc:"pasted metadata instead of metadata_url; read and not kept" rule:"saml_xml"`
	EntityID              string              `json:"entity_id,omitempty" rule:"saml_entity_id"`
	ACSURLs               []string            `json:"acs_urls,omitempty" rule:"saml_acs" item:"saml_url"`
	DefaultACS            string              `json:"default_acs,omitempty" rule:"saml_url"`
	NameIDFormat          string              `json:"name_id_format,omitempty" enum:"persistent,emailAddress" doc:"persistent if left out"`
	Sign                  string              `json:"sign,omitempty" enum:"assertion,response,both" doc:"assertion if left out"`
	Attributes            []samlAttributeBody `json:"attributes,omitempty" rule:"saml_attrs"`
	RequiredRoles         []string            `json:"required_roles,omitempty" rule:"saml_roles" item:"role_id"`
	RequireSignedRequests bool                `json:"require_signed_requests,omitempty"`
	Certificates          []string            `json:"certificates,omitempty" rule:"saml_certs" item:"saml_pem"`
	SessionSeconds        int                 `json:"session_seconds,omitempty" doc:"300 to 86400; 28800 (8 hours) if left out" rule:"saml_session"`
}

type samlClientCreate struct {
	ID string `json:"id" rule:"role_id"`
	samlClientInput
}

type samlKeyBody struct {
	ID            string `json:"id"`
	State         string `json:"state" enum:"prepared,active,retired" doc:"prepared keys are published and sign nothing; the active key signs; a retired key stays published for 30 days"`
	Certificate   string `json:"certificate" doc:"PEM"`
	NotAfter      string `json:"not_after"`
	PublishDays   int    `json:"publish_days,omitempty" doc:"for a prepared key: how many days it has to be published before it may be activated"`
	ActivatableAt string `json:"activatable_at,omitempty" doc:"for a prepared key: the earliest activation"`
	ActivatedAt   string `json:"activated_at,omitempty"`
	RetiredAt     string `json:"retired_at,omitempty"`
	Warning       string `json:"warning,omitempty" enum:"expires_soon,expired" doc:"the certificate ends within 60 days, or has ended; an application cannot sign in while the active one has ended"`
}

type samlKeyList struct {
	Items []samlKeyBody `json:"items"`
}

type samlPrepareInput struct {
	PublishDays int `json:"publish_days,omitempty" doc:"how many days the new key is published before it may be activated, 1 to 90; 14 if left out. The metadata lists it at once, but only the active key signs, so an application that pinned the certificate needs this time" rule:"saml_days"`
}

// WithSAML gives the API the SAML identity provider service. Without it the
// routes answer not found.
func (a *API) WithSAML(s *samlidp.Service) *API {
	a.saml = s
	return a
}

func (c *call) samlService() (*samlidp.Service, error) {
	if c.saml == nil || c.tenant == directory.SystemTenant {
		return nil, directory.ErrNotFound
	}
	return c.saml, nil
}

func (c *call) issuer() string { return c.publicURL + "/t/" + url.PathEscape(c.tenant) }

func pemOf(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func toSAMLBody(c *call, s directory.SAMLClient, locked bool) samlClientBody {
	b := samlClientBody{
		ID: s.ID, Name: s.Name, Disabled: s.Disabled, EntityID: s.EntityID, ACSURLs: s.ACSURLs, DefaultACS: s.DefaultACS,
		NameIDFormat: s.NameIDFormat, Sign: s.Sign, RequiredRoles: s.RequiredRoles, RequireSignedRequests: s.RequireSignedRequests,
		SessionSeconds: s.SessionSeconds, MetadataURL: s.MetadataURL, Locked: locked,
		Attributes:   make([]samlAttributeBody, len(s.Attributes)),
		Certificates: []string{},
		IdPEntityID:  samlidp.EntityID(c.issuer()), IdPSSOURL: samlidp.SSOURL(c.issuer(), s.ID),
		IdPMetadataURL: c.issuer() + samlidp.Path + "/" + url.PathEscape(s.ID) + "/idp-metadata",
	}
	for i, a := range s.Attributes {
		b.Attributes[i] = samlAttributeBody{Source: a.Source, Name: a.Name, FriendlyName: a.FriendlyName, Format: a.Format}
	}
	for _, cert := range s.Certificates {
		if der, err := base64.StdEncoding.DecodeString(cert); err == nil {
			b.Certificates = append(b.Certificates, pemOf(der))
		}
	}
	if !s.MetadataReadAt.IsZero() {
		b.MetadataReadAt = s.MetadataReadAt.UTC().Format(time.RFC3339)
	}
	return b
}

func (in samlClientInput) registration(id string) (samlidp.Registration, error) {
	r := samlidp.Registration{
		SAMLClient: directory.SAMLClient{
			ID: id, Name: in.Name, Disabled: in.Disabled, EntityID: in.EntityID, ACSURLs: in.ACSURLs, DefaultACS: in.DefaultACS,
			NameIDFormat: in.NameIDFormat, Sign: in.Sign, RequiredRoles: in.RequiredRoles, RequireSignedRequests: in.RequireSignedRequests,
			SessionSeconds: in.SessionSeconds,
		},
		MetadataURL: in.MetadataURL, MetadataXML: in.MetadataXML,
	}
	for _, a := range in.Attributes {
		r.Attributes = append(r.Attributes, directory.SAMLAttribute{Source: a.Source, Name: a.Name, FriendlyName: a.FriendlyName, Format: a.Format})
	}
	for _, p := range in.Certificates {
		block, rest := pem.Decode([]byte(p))
		if block == nil || block.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
			return r, fmt.Errorf("%w: certificates are PEM, one certificate each", directory.ErrInvalid)
		}
		r.Certificates = append(r.Certificates, base64.StdEncoding.EncodeToString(block.Bytes))
	}
	return r, nil
}

func samlDetails(r samlidp.Registration) map[string]any {
	return map[string]any{
		"disabled": r.Disabled, "acs_urls": len(r.ACSURLs), "attributes": len(r.Attributes), "required_roles": len(r.RequiredRoles),
		"name_id_format": r.NameIDFormat, "sign": r.Sign, "require_signed_requests": r.RequireSignedRequests,
		"metadata": r.MetadataURL != "" || r.MetadataXML != "",
	}
}

func listSAMLClients(c *call) (any, error) {
	if _, err := c.samlService(); err != nil {
		return nil, err
	}
	limit, after, err := c.pageOf()
	if err != nil {
		return nil, err
	}
	rows, err := directory.ListSAMLClients(c.ctx(), c.pool, c.tenant, after, limit+1)
	if err != nil {
		return nil, err
	}
	rows, next := trim(rows, limit, func(s directory.SAMLClient) string { return s.ID })
	ids := make([]string, len(rows))
	for i, s := range rows {
		ids[i] = s.ID
	}
	owned, err := directory.Owned(c.ctx(), c.pool, c.tenant, directory.KindClient, ids)
	if err != nil {
		return nil, err
	}
	out := samlClientList{Items: make([]samlClientBody, len(rows)), Next: next}
	for i, s := range rows {
		out.Items[i] = toSAMLBody(c, s, owned[s.ID])
	}
	return out, nil
}

func getSAMLClient(c *call) (any, error) {
	return readSAMLClient(c, c.param("client"))
}

func readSAMLClient(c *call, id string) (any, error) {
	if _, err := c.samlService(); err != nil {
		return nil, err
	}
	s, err := directory.GetSAMLClient(c.ctx(), c.pool, c.tenant, id)
	if err != nil {
		return nil, err
	}
	owned, err := directory.Owned(c.ctx(), c.pool, c.tenant, directory.KindClient, []string{id})
	if err != nil {
		return nil, err
	}
	return toSAMLBody(c, s, owned[id]), nil
}

func createSAMLClient(c *call) (any, error) {
	svc, err := c.samlService()
	if err != nil {
		return nil, err
	}
	in, err := decode[samlClientCreate](c)
	if err != nil {
		return nil, err
	}
	reg, err := in.registration(in.ID)
	if err != nil {
		return nil, err
	}
	c.target, c.details = in.ID, samlDetails(reg)
	if _, err := svc.Create(c.ctx(), c.tenant, reg); err != nil {
		return nil, err
	}
	return readSAMLClient(c, in.ID)
}

func putSAMLClient(c *call) (any, error) {
	svc, err := c.samlService()
	if err != nil {
		return nil, err
	}
	in, err := decode[samlClientInput](c)
	if err != nil {
		return nil, err
	}
	id := c.param("client")
	reg, err := in.registration(id)
	if err != nil {
		return nil, err
	}
	c.details = samlDetails(reg)
	_, change, err := svc.Update(c.ctx(), c.tenant, reg)
	if err != nil {
		return nil, err
	}
	// What the administrator changed about where assertions go, as numbers.
	c.details["entity_id_changed"] = change.EntityIDChanged
	c.details["acs_added"], c.details["acs_removed"] = change.ACSAdded, change.ACSGone
	c.details["certificates_changed"] = change.CertificatesChange
	return readSAMLClient(c, id)
}

func deleteSAMLClient(c *call) (any, error) {
	if _, err := c.samlService(); err != nil {
		return nil, err
	}
	return nil, directory.DeleteSAMLClient(c.ctx(), c.pool, c.tenant, c.param("client"))
}

func toKeyBody(k samlidp.Key, now time.Time) samlKeyBody {
	b := samlKeyBody{ID: k.ID, State: k.State, Certificate: pemOf(k.Certificate), NotAfter: k.NotAfter.UTC().Format(time.RFC3339)}
	if k.State == samlidp.StatePrepared {
		b.PublishDays, b.ActivatableAt = k.PublishDays, k.ActivatableAt.UTC().Format(time.RFC3339)
	}
	if !k.ActivatedAt.IsZero() {
		b.ActivatedAt = k.ActivatedAt.UTC().Format(time.RFC3339)
	}
	if !k.RetiredAt.IsZero() {
		b.RetiredAt = k.RetiredAt.UTC().Format(time.RFC3339)
	}
	switch {
	case k.State == samlidp.StateRetired:
	case !now.Before(k.NotAfter):
		b.Warning = "expired"
	case k.NotAfter.Sub(now) < samlidp.WarnBefore:
		b.Warning = "expires_soon"
	}
	return b
}

func listSAMLKeys(c *call) (any, error) {
	svc, err := c.samlService()
	if err != nil {
		return nil, err
	}
	keys, err := svc.Keys.List(c.ctx(), c.tenant)
	if err != nil {
		return nil, err
	}
	out := samlKeyList{Items: make([]samlKeyBody, len(keys))}
	for i, k := range keys {
		out.Items[i] = toKeyBody(k, time.Now())
	}
	return out, nil
}

func prepareSAMLKey(c *call) (any, error) {
	svc, err := c.samlService()
	if err != nil {
		return nil, err
	}
	in, err := decode[samlPrepareInput](c)
	if err != nil {
		return nil, err
	}
	k, err := svc.Keys.Prepare(c.ctx(), c.tenant, in.PublishDays)
	if errors.Is(err, samlidp.ErrPrepared) {
		return nil, fmt.Errorf("%w: a key is prepared already", directory.ErrExists)
	}
	if err != nil {
		return nil, err
	}
	c.details = map[string]any{"publish_days": k.PublishDays}
	return toKeyBody(k, time.Now()), nil
}

func activateSAMLKey(c *call) (any, error) {
	svc, err := c.samlService()
	if err != nil {
		return nil, err
	}
	err = svc.Keys.Activate(c.ctx(), c.tenant)
	switch {
	case errors.Is(err, samlidp.ErrNothingPrepared):
		return nil, directory.ErrNotFound
	case errors.Is(err, samlidp.ErrTooEarly):
		return nil, fmt.Errorf("%w: the prepared key has not been published for as many days as it was prepared with; applications that pinned the certificate need that time", directory.ErrInvalid)
	}
	return nil, err
}

func dropSAMLKey(c *call) (any, error) {
	svc, err := c.samlService()
	if err != nil {
		return nil, err
	}
	err = svc.Keys.DropPrepared(c.ctx(), c.tenant)
	if errors.Is(err, samlidp.ErrNothingPrepared) {
		return nil, directory.ErrNotFound
	}
	return nil, err
}
