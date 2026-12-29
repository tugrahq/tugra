package social_test

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/saml/samltest"
)

const (
	samlSlug   = "okta"
	samlSP     = publicURL + "/t/acme/saml/okta/metadata"
	samlACS    = publicURL + "/t/acme/login/saml/okta/acs"
	samlEntity = "https://idp.example.com/entity"
	samlSSO    = "https://idp.example.com/sso"
)

func newIdP(t *testing.T) *samltest.IdP {
	t.Helper()
	i := samltest.New(t, samlEntity)
	i.SSOURL = samlSSO
	return i
}

// configureSAML gives acme a SAML provider with the metadata of the identity provider.
func (f *fixture) configureSAML(i *samltest.IdP, mod func(*idpstore.Config)) {
	f.t.Helper()
	cfg := idpstore.Config{
		Provider: samlSlug, ClientID: samlSP, Enabled: true, AllowSignUp: true, ButtonLabel: "Okta",
		// A response has no email_verified: an address counts as verified only
		// where the administrator vouches for its domain.
		AllowedDomains: []string{"example.com"}, EmailTrust: idpstore.TrustDomains,
		SAML: &idpstore.SAML{MetadataXML: i.MetadataXML()},
	}
	if mod != nil {
		mod(&cfg)
	}
	if err := f.idps.Put(context.Background(), "acme", cfg); err != nil {
		f.t.Fatal(err)
	}
}

// authnRequest is what the redirect to the identity provider carries.
type authnRequest struct {
	ID, Issuer, ACS, Destination, ForceAuthn, Binding string
	Relay                                             string
	URL                                               *url.URL
}

type authnXML struct {
	XMLName     xml.Name `xml:"AuthnRequest"`
	ID          string   `xml:"ID,attr"`
	Destination string   `xml:"Destination,attr"`
	ACS         string   `xml:"AssertionConsumerServiceURL,attr"`
	ForceAuthn  string   `xml:"ForceAuthn,attr"`
	Binding     string   `xml:"ProtocolBinding,attr"`
	Issuer      string   `xml:"Issuer"`
}

func readAuthn(t *testing.T, start reply) authnRequest {
	t.Helper()
	if start.StatusCode != http.StatusSeeOther {
		t.Fatalf("start: %d\n%s", start.StatusCode, start.body)
	}
	loc := start.location()
	if loc.Scheme+"://"+loc.Host+loc.Path != samlSSO {
		t.Fatalf("the redirect goes to %s", loc)
	}
	raw, err := base64.StdEncoding.DecodeString(loc.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	doc, err := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var a authnXML
	if err := xml.Unmarshal(doc, &a); err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	return authnRequest{ID: a.ID, Issuer: a.Issuer, ACS: a.ACS, Destination: a.Destination, ForceAuthn: a.ForceAuthn, Binding: a.Binding, Relay: loc.Query().Get("RelayState"), URL: loc}
}

// startSAML runs the request of an application with idp_hint and returns the
// authentication request that went to the identity provider.
func (b *browser) startSAML(extra ...string) authnRequest {
	b.f.t.Helper()
	auth := b.get(authorizeURL(append([]string{"idp_hint", samlSlug}, extra...)...))
	if auth.StatusCode != http.StatusFound {
		b.f.t.Fatalf("authorize: %d\n%s", auth.StatusCode, auth.body)
	}
	return readAuthn(b.f.t, b.get(auth.Header.Get("Location")))
}

// respond posts a response as the browser does after the identity provider: a
// cross-site POST, so no cookie comes with it.
func (b *browser) respond(i *samltest.IdP, a authnRequest, mod func(*samltest.Options)) reply {
	b.f.t.Helper()
	o := samltest.Options{ACS: samlACS, Audience: samlSP, InResponseTo: a.ID}
	if mod != nil {
		mod(&o)
	}
	return b.post(a.Relay, samltest.Encode(i.Response(o)))
}

func (b *browser) post(relay, response string) reply {
	form := url.Values{"SAMLResponse": {response}}
	if relay != "" {
		form.Set("RelayState", relay)
	}
	return b.do(http.MethodPost, samlACS, visit{form: form, crossSite: true})
}

// finish takes the ticket of the ACS to the last step, with the cookies.
func (b *browser) finish(res reply) reply {
	b.f.t.Helper()
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "/login/social/continue?ticket=") {
		b.f.t.Fatalf("the ACS did not hand out a ticket: %d %s\n%s", res.StatusCode, res.Header.Get("Location"), res.body)
	}
	return b.get(res.Header.Get("Location"))
}

func TestSAMLSignsUp(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	b := f.browser()
	a := b.startSAML()
	if a.Issuer != samlSP || a.ACS != samlACS || a.Destination != samlSSO || a.Binding != saml.BindingPost || a.ForceAuthn != "" {
		t.Errorf("request %+v", a)
	}
	if !strings.HasPrefix(a.ID, "_") || len(a.Relay) != 43 {
		t.Errorf("id %q, relay state %q", a.ID, a.Relay)
	}
	res := b.respond(i, a, func(o *samltest.Options) {
		o.NameID = "ada-1"
		o.Format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		o.Attributes = map[string][]string{"email": {"Ada@Example.com"}, "displayName": {"Ada Lovelace"}}
	})
	tok := wantTokens(t, f, b.finish(res))
	claims := claimsOf(t, tok.body["access_token"].(string))
	if claims["email"] != "ada@example.com" || claims["idp"] != samlSlug {
		t.Errorf("claims %v", claims)
	}
	if _, name := f.ssoRow(); name == nil || *name != samlSlug {
		t.Errorf("idp of the session %v", name)
	}
	if got := f.results(); len(got) != 1 || got[0] != "saml/success" {
		t.Errorf("metrics %v", got)
	}
	if n := f.count(`SELECT count(*) FROM user_identities WHERE provider = $1 AND issuer = $2 AND subject = 'ada-1'`, samlSlug, samlEntity); n != 1 {
		t.Errorf("%d identities with the entity id of the provider", n)
	}
	// The domain is listed and trusted, so the address counts as verified.
	if u, ok := f.userByEmail("acme", "ada@example.com"); !ok || !u.EmailVerified {
		t.Errorf("user %+v", u)
	}
	// The same person comes back.
	b = f.browser()
	a = b.startSAML()
	_ = wantTokens(t, f, b.finish(b.respond(i, a, func(o *samltest.Options) {
		o.NameID, o.Format = "ada-1", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		o.Attributes = map[string][]string{"email": {"ada@example.com"}}
	})))
	if n := f.count(`SELECT count(*) FROM users WHERE tenant_id = 'acme'`); n != 1 {
		t.Errorf("%d users", n)
	}
}

func TestSAMLButtonAndForcedLogin(t *testing.T) {
	f := newFixture(t)
	f.configureSAML(newIdP(t), nil)
	b := f.browser()
	page := b.get(b.get(authorizeURL()).Header.Get("Location"))
	if !strings.Contains(page.body, "Continue with Okta") || !strings.Contains(page.body, "login/social/okta?") {
		t.Fatalf("no button:\n%s", page.body)
	}
	if a := f.browser().startSAML("prompt", "login"); a.ForceAuthn != "true" {
		t.Errorf("ForceAuthn %q", a.ForceAuthn)
	}
}

// A response that is posted without the cookie signs nobody in: the ticket is
// for the browser of the start only.
func TestSAMLTicketIsForTheBrowserOfTheStart(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	victim := f.browser()
	a := victim.startSAML()
	attacker := f.browser()
	res := attacker.respond(i, a, nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	got := attacker.get(res.Header.Get("Location"))
	wantPage(t, got, http.StatusBadRequest)
	if f.ssoCount() != 0 {
		t.Error("a session was made")
	}
	if r := f.results(); len(r) == 0 || r[len(r)-1] != "saml/binding_failed" {
		t.Errorf("metrics %v", r)
	}
	// The ticket was not used up: the browser of the start can still use it.
	wantTokens(t, f, victim.get(res.Header.Get("Location")))
}

func TestSAMLRefusals(t *testing.T) {
	tests := map[string]struct {
		mod    func(*samltest.Options)
		reason string
	}{
		"unsigned":             {func(o *samltest.Options) { o.Unsigned = true }, "signature_invalid"},
		"another request":      {func(o *samltest.Options) { o.InResponseTo = "_other" }, "assertion_invalid"},
		"no request at all":    {func(o *samltest.Options) { o.OmitInResponseTo = true }, "assertion_invalid"},
		"another audience":     {func(o *samltest.Options) { o.Audience = "https://other.example.com" }, "assertion_invalid"},
		"another destination":  {func(o *samltest.Options) { o.Destination = "https://evil.example.com/acs" }, "assertion_invalid"},
		"another issuer":       {func(o *samltest.Options) { o.Issuer = "https://evil.example.com" }, "assertion_invalid"},
		"expired":              {func(o *samltest.Options) { o.Now = time.Now().Add(-time.Hour) }, "assertion_invalid"},
		"the provider said no": {func(o *samltest.Options) { o.Status = "urn:oasis:names:tc:SAML:2.0:status:AuthnFailed" }, "provider_denied"},
		"a name that changes":  {func(o *samltest.Options) { o.Format = saml.FormatTransient }, "assertion_invalid"},
		"sha-1":                {func(o *samltest.Options) { o.Method = samltest.SigSHA1 }, "response_invalid"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			i := newIdP(t)
			f.configureSAML(i, nil)
			b := f.browser()
			a := b.startSAML()
			res := b.respond(i, a, tc.mod)
			wantAppError(t, res, "access_denied")
			if got := f.results(); len(got) != 1 || got[0] != "saml/"+tc.reason {
				t.Errorf("metrics %v, want %s", got, tc.reason)
			}
			fails := f.audit(t, "acme", "user.sign_in")
			if len(fails) != 1 || fails[0].Details["reason"] != tc.reason || fails[0].Details["idp"] != samlSlug {
				t.Fatalf("audit %+v", fails)
			}
			if n := f.count(`SELECT count(*) FROM users`); n != 0 {
				t.Errorf("%d users", n)
			}
			if strings.Contains(f.logs.String(), "ada@example.com") {
				t.Error("the log holds the address")
			}
		})
	}
}

func TestSAMLSignedByAnotherKey(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	attacker := samltest.NewKey(t, samlEntity, true)
	b := f.browser()
	a := b.startSAML()
	wantAppError(t, b.respond(attacker, a, nil), "access_denied")
	if got := f.results(); len(got) != 1 || got[0] != "saml/signature_invalid" {
		t.Errorf("metrics %v", got)
	}
}

// A certificate with a short RSA key that an earlier release stored signs
// nobody in.
func TestSAMLStoredWeakCertificate(t *testing.T) {
	f := newFixture(t)
	f.configureSAML(newIdP(t), nil)
	weak := weakIdP(t, samlEntity)
	weak.SSOURL = samlSSO
	if _, err := f.pool.Exec(context.Background(), `UPDATE identity_providers SET saml_certs = ARRAY[$1]`, base64.StdEncoding.EncodeToString(weak.Cert.Raw)); err != nil {
		t.Fatal(err)
	}
	b := f.browser()
	a := b.startSAML()
	wantAppError(t, b.respond(weak, a, nil), "server_error")
}

func TestSAMLReplayAndStateReuse(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	same := func(o *samltest.Options) { o.AssertionID = "_fixed-assertion-id" }
	b := f.browser()
	a := b.startSAML()
	res := b.respond(i, a, same)
	wantTokens(t, f, b.finish(res))
	// The state is used up: the same post again is refused.
	again := b.post(a.Relay, samltest.Encode(i.Response(samltest.Options{ACS: samlACS, Audience: samlSP, InResponseTo: a.ID, AssertionID: "_fixed-assertion-id"})))
	wantPage(t, again, http.StatusBadRequest)
	// A new flow with the same assertion id is a replay, by whatever request.
	b2 := f.browser()
	a2 := b2.startSAML()
	wantAppError(t, b2.respond(i, a2, same), "access_denied")
	got := f.results()
	if len(got) != 3 || got[0] != "saml/success" || got[1] != "saml/state_invalid" || got[2] != "saml/assertion_replayed" {
		t.Errorf("metrics %v", got)
	}
	if n := f.count(`SELECT count(*) FROM saml_assertions WHERE tenant_id = 'acme' AND provider = $1`, samlSlug); n != 1 {
		t.Errorf("%d assertions recorded", n)
	}
}

func TestSAMLStateIsOfTheStartOfTheProvider(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	response := samltest.Encode(i.Response(samltest.Options{ACS: samlACS, Audience: samlSP, InResponseTo: "_x"}))
	for name, relay := range map[string]string{"none": "", "unknown": strings.Repeat("A", 43), "not a state": "https://evil.example.com"} {
		t.Run(name, func(t *testing.T) {
			wantPage(t, f.browser().post(relay, response), http.StatusBadRequest)
		})
	}
	// A state of the start of a SAML provider does not do at the callback of OpenID Connect.
	b := f.browser()
	a := b.startSAML()
	cb := b.get(publicURL + "/t/acme/login/social/" + samlSlug + "/callback?code=x&state=" + a.Relay)
	wantPage(t, cb, http.StatusBadRequest)
	// A state of the start of an OpenID Connect provider does not do at the ACS.
	f.configureOIDC(nil)
	f.person("pat@example.com", true)
	auth := b.get(authorizeURL("idp_hint", corpSlug))
	oidcStart := b.get(auth.Header.Get("Location"))
	relay := oidcStart.location().Query().Get("state")
	wantPage(t, b.post(relay, response), http.StatusBadRequest)
}

func TestSAMLACSIsStrict(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	b := f.browser()
	if res := b.get(samlACS); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d", res.StatusCode)
	}
	if res := b.do(http.MethodPost, samlACS, visit{form: url.Values{"x": {"y"}}, header: http.Header{"Content-Type": {"application/json"}}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("json: %d", res.StatusCode)
	}
	if res := b.do(http.MethodPost, publicURL+"/t/acme/login/saml/Bad_Slug/acs", visit{form: url.Values{"x": {"y"}}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("slug: %d", res.StatusCode)
	}
	// No response: the flow ends where it started.
	a := b.startSAML()
	wantAppError(t, b.post(a.Relay, ""), "access_denied")
	// A repeated field is refused.
	a = b.startSAML()
	form := url.Values{"SAMLResponse": {"a", "b"}, "RelayState": {a.Relay}}
	wantAppError(t, b.do(http.MethodPost, samlACS, visit{form: form, crossSite: true}), "access_denied")
	// Too large.
	big := strings.Repeat("A", 2<<20)
	a = b.startSAML()
	if res := b.post(a.Relay, big); res.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("large: %d", res.StatusCode)
	}
	// Just under the limit of the response is read and refused by the checks.
	a = b.startSAML()
	wantAppError(t, b.post(a.Relay, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), 300<<10))), "access_denied")
}

func TestSAMLDisabledWhileAtTheProvider(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	b := f.browser()
	a := b.startSAML()
	f.setEnabled("acme", samlSlug, false)
	wantAppError(t, b.respond(i, a, nil), "access_denied")
}

func TestSAMLWithoutSignUp(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, func(c *idpstore.Config) { c.AllowSignUp = false })
	b := f.browser()
	wantAppError(t, b.respond(i, b.startSAML(), nil), "access_denied")
	if got := f.results(); len(got) != 1 || got[0] != "saml/sign_up_disabled" {
		t.Errorf("metrics %v", got)
	}
}

// An address that nobody verified does not sign in to the account that has it.
func TestSAMLDoesNotLinkByAnUnverifiedAddress(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, func(c *idpstore.Config) { c.AllowedDomains, c.EmailTrust = nil, idpstore.TrustClaim })
	ada := f.user("acme", directory.Profile{Email: "ada@example.com"}, adaPassword)
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	b := f.browser()
	wantAppError(t, b.respond(i, b.startSAML(), nil), "access_denied")
	if got := f.results(); len(got) != 1 || got[0] != "saml/email_not_verified" {
		t.Errorf("metrics %v", got)
	}
	if n := f.count(`SELECT count(*) FROM user_identities`); n != 0 {
		t.Errorf("%d identities", n)
	}
}

// The administrator who lists the domains and says that the provider is the
// authority for them makes the address count as verified.
func TestSAMLTrustsItsDomains(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, func(c *idpstore.Config) {
		c.AllowedDomains, c.EmailTrust, c.LinkByEmail = []string{"example.com"}, idpstore.TrustDomains, true
	})
	ada := f.user("acme", directory.Profile{Email: "ada@example.com"}, adaPassword)
	f.exec(`UPDATE users SET email_verified = true WHERE id = $1`, ada.ID)
	b := f.browser()
	wantTokens(t, f, b.finish(b.respond(i, b.startSAML(), nil)))
	if n := f.count(`SELECT count(*) FROM user_identities WHERE user_id = $1 AND provider = $2`, ada.ID, samlSlug); n != 1 {
		t.Errorf("%d identities", n)
	}
	// An address of another domain does not pass.
	b = f.browser()
	res := b.respond(i, b.startSAML(), func(o *samltest.Options) {
		o.NameID = "bob"
		o.Format = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		o.Attributes = map[string][]string{"mail": {"bob@evil.example.org"}}
	})
	wantAppError(t, res, "access_denied")
	if got := f.results(); got[len(got)-1] != "saml/domain_not_allowed" {
		t.Errorf("metrics %v", got)
	}
}

func TestSAMLAttributeNames(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, func(c *idpstore.Config) {
		c.SAML.EmailAttribute, c.SAML.NameAttribute, c.SAML.SubjectAttribute = "corp:mail", "corp:name", "corp:id"
	})
	b := f.browser()
	res := b.respond(i, b.startSAML(), func(o *samltest.Options) {
		o.Format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" // not the subject here
		o.Attributes = map[string][]string{"corp:mail": {"grace@example.com"}, "corp:name": {"Grace Hopper"}, "corp:id": {"emp-77"}, "mail": {"other@example.com"}}
	})
	wantTokens(t, f, b.finish(res))
	if n := f.count(`SELECT count(*) FROM user_identities WHERE subject = 'emp-77' AND provider = $1`, samlSlug); n != 1 {
		t.Errorf("%d identities", n)
	}
	if _, ok := f.userByEmail("acme", "grace@example.com"); !ok {
		t.Error("the address of the chosen attribute is not used")
	}
}

func TestSAMLExpiredMetadataIsUnavailable(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	f.exec(`UPDATE identity_providers SET saml_valid_until = now() - interval '1 hour' WHERE provider = $1`, samlSlug)
	b := f.browser()
	auth := b.get(authorizeURL("idp_hint", samlSlug))
	start := b.get(auth.Header.Get("Location"))
	wantAppError(t, start, "temporarily_unavailable")
	if got := f.results(); len(got) != 1 || got[0] != "saml/provider_unavailable" {
		t.Errorf("metrics %v", got)
	}
}

// Metadata from an address is fetched again before a sign-in once it is old: a
// rollover of the certificate needs no change by the administrator.
func TestSAMLMetadataRefreshAtTheStart(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	next := samltest.NewKey(t, samlEntity, false)
	next.SSOURL = samlSSO
	var doc atomic.Value
	doc.Store(i.MetadataXML())
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, doc.Load().(string))
	}))
	t.Cleanup(srv.Close)
	var later atomic.Int64 // seconds that the clock of the store is ahead
	f.idps.WithClock(func() time.Time { return time.Now().Add(time.Duration(later.Load()) * time.Second) })
	f.configureSAML(i, func(c *idpstore.Config) { c.SAML = &idpstore.SAML{MetadataURL: srv.URL} })
	if hits.Load() != 1 {
		t.Fatalf("%d fetches at the save", hits.Load())
	}
	b := f.browser()
	_ = b.startSAML()
	if hits.Load() != 1 {
		t.Errorf("fresh metadata was fetched again: %d", hits.Load())
	}
	// The provider rolled over to a new key; the metadata has both.
	doc.Store(i.MetadataXML(next.Cert.Raw))
	f.exec(`UPDATE identity_providers SET saml_fetched_at = now() - interval '13 hours' WHERE provider = $1`, samlSlug)
	a := b.startSAML()
	if hits.Load() != 2 {
		t.Fatalf("%d fetches after 13 hours", hits.Load())
	}
	if n := f.count(`SELECT cardinality(saml_certs) FROM identity_providers WHERE provider = $1`, samlSlug); n != 2 {
		t.Errorf("%d certificates", n)
	}
	wantTokens(t, f, b.finish(b.respond(next, a, nil)))
	// A broken address does not stop sign-in with the metadata that is stored,
	// and is not asked again at once.
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.Error(w, "no", 500) })
	later.Store(120)
	f.exec(`UPDATE identity_providers SET saml_fetched_at = now() - interval '13 hours' WHERE provider = $1`, samlSlug)
	before := hits.Load()
	_ = f.browser().startSAML()
	_ = f.browser().startSAML()
	if hits.Load() != before+1 {
		t.Errorf("%d fetches for two sign-ins while the address is broken", hits.Load()-before)
	}
	// Metadata with another entity id is not this provider: it is not stored.
	other := samltest.New(t, "https://other.example.com/entity")
	other.SSOURL = samlSSO
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, other.MetadataXML()) })
	f.exec(`UPDATE identity_providers SET saml_fetched_at = now() - interval '13 hours' WHERE provider = $1`, samlSlug)
	cfg, err := f.idps.Effective(context.Background(), "acme", samlSlug)
	if err != nil {
		t.Fatal(err)
	}
	later.Store(240) // past the retry of the failed attempt
	if _, err := f.idps.RefreshSAML(context.Background(), "acme", cfg); err == nil {
		t.Error("metadata of another entity was taken")
	}
	var em *idpstore.ErrMetadata
	if _, err := f.idps.RefreshSAML(context.Background(), "acme", cfg); !errors.As(err, &em) {
		t.Errorf("error %v", err)
	}
}

func TestSAMLLink(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	ada := f.user("acme", directory.Profile{Email: "ada@example.com"}, adaPassword)
	b := f.browser()
	b.signedInAs(ada)
	start := b.accountPost(url.Values{"link": {samlSlug}, "password": {adaPassword}})
	a := readAuthn(t, start)
	if a.ForceAuthn != "true" {
		t.Errorf("a link asks the person to sign in again: %q", a.ForceAuthn)
	}
	res := b.respond(i, a, func(o *samltest.Options) { o.NameID = "ada-at-okta" })
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d\n%s", res.StatusCode, res.body)
	}
	wantResult(t, b.get(res.Header.Get("Location")), "linked")
	if n := f.count(`SELECT count(*) FROM user_identities WHERE user_id = $1 AND provider = $2 AND subject = 'ada-at-okta' AND issuer = $3`, ada.ID, samlSlug, samlEntity); n != 1 {
		t.Errorf("%d identities", n)
	}
	// The account page offers the provider.
	page := b.get(accountURL)
	if !strings.Contains(page.body, "Okta, ") {
		t.Errorf("the account page has no provider:\n%s", page.body)
	}
}

// A provider that now has another entity id is not the one that vouched for the
// identities: they do not sign in.
func TestSAMLIssuerChanged(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, nil)
	persistent := func(o *samltest.Options) {
		o.NameID, o.Format = "ada-1", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
		o.Attributes = map[string][]string{"email": {"ada@example.com"}}
	}
	b := f.browser()
	wantTokens(t, f, b.finish(b.respond(i, b.startSAML(), persistent)))
	// The settings cannot move to another entity while there are identities.
	moved := samltest.New(t, "https://idp2.example.com/entity")
	moved.SSOURL = samlSSO
	if err := f.idps.Put(context.Background(), "acme", idpstore.Config{
		Provider: samlSlug, ClientID: samlSP, Enabled: true, SAML: &idpstore.SAML{MetadataXML: moved.MetadataXML()},
	}); err == nil {
		t.Fatal("the entity id changed under the identities")
	}
	// A row that has changed behind the store is caught at the sign-in.
	f.exec(`UPDATE identity_providers SET issuer = 'https://idp2.example.com/entity' WHERE provider = $1`, samlSlug)
	b = f.browser()
	wantAppError(t, b.respond(i, b.startSAML(), func(o *samltest.Options) {
		persistent(o)
		o.Issuer = "https://idp2.example.com/entity"
	}), "access_denied")
	if got := f.results(); got[len(got)-1] != "saml/issuer_changed" {
		t.Errorf("metrics %v", got)
	}
}

func TestSAMLServiceProviderMetadata(t *testing.T) {
	f := newFixture(t)
	i := newIdP(t)
	f.configureSAML(i, func(c *idpstore.Config) { c.Enabled = false })
	url := publicURL + "/t/acme/saml/okta/metadata"
	// A provider that is turned off has it, so that the identity provider can be set up first.
	res := f.browser().get(url)
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/samlmetadata+xml") ||
		res.Header.Get("Cache-Control") != "no-store" || !strings.Contains(res.body, `entityID="`+samlSP+`"`) || !strings.Contains(res.body, `Location="`+samlACS+`"`) {
		t.Fatalf("%d %v\n%s", res.StatusCode, res.Header, res.body)
	}
	// It has nothing of the settings.
	for _, secret := range []string{samlEntity, samlSSO, "BEGIN", "CERTIFICATE"} {
		if strings.Contains(res.body, secret) {
			t.Errorf("the metadata has %q", secret)
		}
	}
	// Not for a provider of another type, one that does not exist, another tenant, a bad slug or another method.
	f.configureOIDC(nil)
	for name, u := range map[string]string{
		"oidc":       publicURL + "/t/acme/saml/corp/metadata",
		"none":       publicURL + "/t/acme/saml/nobody/metadata",
		"google":     publicURL + "/t/acme/saml/google/metadata",
		"bad slug":   publicURL + "/t/acme/saml/Bad_Slug/metadata",
		"the system": publicURL + "/t/system/saml/okta/metadata",
		"globex":     publicURL + "/t/globex/saml/okta/metadata",
	} {
		if r := f.browser().get(u); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
	if r := f.browser().do(http.MethodPost, url, visit{form: map[string][]string{"a": {"b"}}}); r.StatusCode != http.StatusMethodNotAllowed && r.StatusCode != http.StatusNotFound {
		t.Errorf("POST: %d", r.StatusCode)
	}
}

// weakIdP makes a provider whose RSA key is too short to be trusted.
func weakIdP(t *testing.T, entityID string) *samltest.IdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024) // NOSONAR: the test of the refusal
	if err != nil {
		t.Fatal(err)
	}
	return samltest.FromKey(t, entityID, key)
}
