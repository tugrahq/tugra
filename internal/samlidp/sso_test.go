package samlidp_test

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"html"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/samlidp"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/suspicious"
	"github.com/tugrahq/tugra/internal/totp"
)

const (
	publicURL  = "https://tugra.example.com"
	issuerURL  = publicURL + "/t/acme"
	ssoURL     = issuerURL + "/saml/wiki/sso"
	wikiEntity = "https://wiki.example.com/sp"
	wikiACS    = "https://wiki.example.com/acs"
)

type ssoFixture struct {
	t        *testing.T
	ep       *samlidp.Endpoint
	svc      *samlidp.Service
	sessions *sso.Service
	logins   *login.Store
	user     directory.User
	keys     *samlidp.Keys
}

func newSSO(t *testing.T) *ssoFixture {
	t.Helper()
	pool, keys, box := setup(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	limiter := ratelimit.New(pool, box.Derive("ratelimit"))
	recorder := audit.NewRecorder(pool, logger)
	recorder.Limiter = limiter
	sessions, err := sso.NewService(pool, publicURL)
	if err != nil {
		t.Fatal(err)
	}
	second := login.NewSecondFactor(login.SecondOptions{
		Pool: pool, Factors: totp.NewStore(pool, box, limiter, logger), Steps: onetime.New(pool), SSO: sessions, Audit: recorder,
		Limiter: limiter, ClientIP: clientip.New(nil), PublicURL: publicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: logger,
	})
	svc := &samlidp.Service{Pool: pool, Keys: keys}
	f := &ssoFixture{t: t, svc: svc, sessions: sessions, logins: login.NewStore(pool), keys: keys}
	f.ep = &samlidp.Endpoint{
		Service: svc, Limiter: limiter, ClientIP: clientip.New(nil), Logger: logger, PublicURL: publicURL,
		Logins: f.logins, Sessions: sessions, Second: second, Audit: recorder,
	}
	user, err := directory.CreateUser(ctx, pool, "acme", directory.NewUser{
		Profile:  directory.Profile{Email: "ada@acme.com", Username: "ada", Name: "Ada Lovelace", Metadata: map[string]any{"dept": "R&D <x>", "level": float64(3), "tags": []any{"a"}}},
		Password: "correct horse battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.user = user
	if err := directory.MarkEmailVerified(ctx, pool, "acme", user.ID); err != nil {
		t.Fatal(err)
	}
	if err := directory.CreateRole(ctx, pool, "acme", directory.Role{ID: "wiki-users", Name: "Wiki"}); err != nil {
		t.Fatal(err)
	}
	if err := directory.AssignRole(ctx, pool, "acme", user.ID, "wiki-users"); err != nil {
		t.Fatal(err)
	}
	f.register(samlidp.Registration{SAMLClient: directory.SAMLClient{
		ID: "wiki", Name: "Wiki", EntityID: wikiEntity, ACSURLs: []string{wikiACS}, DefaultACS: wikiACS,
		NameIDFormat: directory.NameIDPersistent, Sign: directory.SignBoth,
		Attributes: []directory.SAMLAttribute{
			{Source: directory.AttrEmail, Name: "mail"}, {Source: directory.AttrName, Name: "cn"},
			{Source: directory.AttrRoles, Name: "groups"}, {Source: "metadata.dept", Name: "dept"}, {Source: "metadata.level", Name: "level"},
			{Source: "metadata.tags", Name: "tags"}, {Source: directory.AttrUsername, Name: "uid", Format: "uri"},
		},
	}})
	return f
}

func (f *ssoFixture) register(r samlidp.Registration) {
	f.t.Helper()
	if _, err := f.svc.Create(ctx, "acme", r); err != nil {
		f.t.Fatal(err)
	}
}

func (f *ssoFixture) update(mutate func(*directory.SAMLClient)) {
	f.t.Helper()
	c, err := directory.GetSAMLClient(ctx, f.svc.Pool, "acme", "wiki")
	if err != nil {
		f.t.Fatal(err)
	}
	mutate(&c)
	if err := directory.UpdateSAMLClient(ctx, f.svc.Pool, "acme", c, directory.SAMLOptions{}); err != nil {
		f.t.Fatal(err)
	}
}

// query returns the query of a request of the application.
func query(t *testing.T, id, issuer, acs string, tweak func(string) string) string {
	t.Helper()
	doc, err := saml.AuthnRequest(saml.Request{ID: id, SPEntityID: issuer, ACSURL: acs, SSOURL: ssoURL, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	s := string(doc)
	if tweak != nil {
		s = tweak(s)
	}
	return redirectQuery(t, s, "relay 1")
}

func redirectQuery(t *testing.T, doc, relay string) string {
	t.Helper()
	var z bytes.Buffer
	w, _ := flate.NewWriter(&z, flate.BestCompression)
	_, _ = w.Write([]byte(doc))
	_ = w.Close()
	q := "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString(z.Bytes()))
	if relay != "" {
		q += "&RelayState=" + url.QueryEscape(relay)
	}
	return q
}

func (f *ssoFixture) get(rawQuery string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	return f.getAt("wiki", rawQuery, cookies)
}

func (f *ssoFixture) getAt(client, rawQuery string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/t/acme/saml/"+client+"/sso?"+rawQuery, nil)
	r.SetPathValue("client", client)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	f.ep.SSO(w, r, "acme", issuerURL)
	return w
}

// session signs the user in and returns the cookies of the browser.
func (f *ssoFixture) session() (sso.Session, []*http.Cookie) {
	f.t.Helper()
	w := httptest.NewRecorder()
	s, err := f.sessions.Establish(ctx, w, "acme", f.user.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return s, w.Result().Cookies()
}

var formField = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)
var formAction = regexp.MustCompile(`<form id="post-form" method="post" action="([^"]*)"`)

// posted returns what the page posts: the address, the response and the relay state.
func posted(t *testing.T, w *httptest.ResponseRecorder) (action, response, relay string) {
	t.Helper()
	body := w.Body.String()
	m := formAction.FindStringSubmatch(body)
	if w.Code != 200 || m == nil {
		t.Fatalf("not a page that posts: %d %s", w.Code, body)
	}
	for _, f := range formField.FindAllStringSubmatch(body, -1) {
		if f[1] == "SAMLResponse" {
			response = html.UnescapeString(f[2])
		} else {
			relay = html.UnescapeString(f[2])
		}
	}
	return html.UnescapeString(m[1]), response, relay
}

func (f *ssoFixture) settings() saml.Settings {
	_, cert, err := f.keys.Signer(ctx, "acme")
	if err != nil {
		f.t.Fatal(err)
	}
	return saml.Settings{IdPEntityID: samlidp.EntityID(issuerURL), SPEntityID: wikiEntity, ACSURL: wikiACS, Certificates: []*x509.Certificate{cert}}
}

func (f *ssoFixture) failures() []string {
	var out []string
	rows, err := f.svc.Pool.Query(ctx, `SELECT coalesce(details->>'reason', '') FROM audit_events WHERE tenant_id = 'acme' AND action = 'saml.sso_failed' ORDER BY id`)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

func TestSSOWithASessionPostsASignedResponse(t *testing.T) {
	f := newSSO(t)
	_, cookies := f.session()
	id := saml.NewRequestID()
	w := f.get(query(t, id, wikiEntity, wikiACS, nil), cookies)
	action, resp, relay := posted(t, w)
	if action != wikiACS || relay != "relay 1" {
		t.Errorf("%q %q", action, relay)
	}
	a, err := saml.Validate(f.settings(), resp, id)
	if err != nil {
		t.Fatal(err)
	}
	if a.NameID != directory.UUIDString(f.user.ID) || a.NameIDFormat != saml.FormatPersistent || a.SessionIndex == "" || strings.Contains(a.SessionIndex, directory.UUIDString(f.user.ID)) {
		t.Errorf("%+v", a)
	}
	want := map[string]string{"mail": "ada@acme.com", "cn": "Ada Lovelace", "groups": "wiki-users", "dept": "R&D <x>", "level": "3", "uid": "ada"}
	for k, v := range want {
		if strings.Join(a.Attributes[k], ",") != v {
			t.Errorf("attribute %s = %v, want %q", k, a.Attributes[k], v)
		}
	}
	if _, ok := a.Attributes["tags"]; ok {
		t.Error("a list was released")
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action https://wiki.example.com") || !strings.Contains(csp, "script-src 'sha256-") || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers %q %q", csp, w.Header().Get("Cache-Control"))
	}
	// The response is bound to this request: another id does not validate it.
	if _, err := saml.Validate(f.settings(), resp, "_other"); err == nil {
		t.Error("a response for another request")
	}
	var n int
	_ = f.svc.Pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = 'saml.sso' AND outcome = 'success' AND details->>'sp' = 'wiki'`).Scan(&n)
	if n != 1 {
		t.Errorf("%d success events", n)
	}
}

func TestSSOWithoutASessionGoesThroughTheSignInPage(t *testing.T) {
	f := newSSO(t)
	id := saml.NewRequestID()
	w := f.get(query(t, id, wikiEntity, wikiACS, nil), nil)
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != 302 || !strings.HasPrefix(loc.String(), issuerURL+login.Path+"?request=") {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Location"))
	}
	state := loc.Query().Get("request")
	stored, err := f.logins.Take(ctx, "acme", state)
	if err != nil || stored.ClientID != "wiki" || !samlidp.IsRequest(stored.Data) {
		t.Fatalf("%+v %v", stored, err)
	}
	if _, err := f.logins.Take(ctx, "acme", state); err == nil {
		t.Error("the state can be used twice")
	}
	// The page signs the user in and continues.
	rec := httptest.NewRecorder()
	session, err := f.sessions.Establish(ctx, rec, "acme", f.user.ID)
	if err != nil {
		t.Fatal(err)
	}
	out := httptest.NewRecorder()
	f.ep.Continue(out, httptest.NewRequest(http.MethodPost, "/", nil), login.Completed{Tenant: "acme", IssuerURL: issuerURL, Request: stored, User: f.user, Session: session})
	_, resp, relay := posted(t, out)
	if relay != "relay 1" {
		t.Errorf("relay %q", relay)
	}
	if _, err := saml.Validate(f.settings(), resp, id); err != nil {
		t.Fatal(err)
	}
	// An address that is taken away while the user signs in is not posted to.
	state2 := loc.Query().Get("request")
	_ = state2
	again := f.get(query(t, saml.NewRequestID(), wikiEntity, wikiACS, nil), nil)
	loc2, _ := url.Parse(again.Header().Get("Location"))
	stored2, _ := f.logins.Take(ctx, "acme", loc2.Query().Get("request"))
	f.update(func(c *directory.SAMLClient) {
		c.ACSURLs, c.DefaultACS = []string{"https://wiki.example.com/acs-new"}, "https://wiki.example.com/acs-new"
	})
	out = httptest.NewRecorder()
	f.ep.Continue(out, httptest.NewRequest(http.MethodPost, "/", nil), login.Completed{Tenant: "acme", IssuerURL: issuerURL, Request: stored2, User: f.user, Session: session})
	if out.Code == 200 || strings.Contains(out.Body.String(), "SAMLResponse") {
		t.Errorf("posted to an address that is not registered any more: %d", out.Code)
	}
}

func TestSSORequestIsBoundToTheRegisteredApplication(t *testing.T) {
	f := newSSO(t)
	_, cookies := f.session()
	good := func(w *httptest.ResponseRecorder) bool {
		return w.Code == 200 && strings.Contains(w.Body.String(), "SAMLResponse")
	}
	cases := map[string]struct {
		q      string
		status int
		reason string
	}{
		"another issuer":          {query(t, "_a1", "https://evil.example.com/sp", wikiACS, nil), 400, "bad_request"},
		"acs that differs by one": {query(t, "_a2", wikiEntity, wikiACS+"/", nil), 400, "acs_mismatch"},
		"acs of another case":     {query(t, "_a3", wikiEntity, "https://WIKI.example.com/acs", nil), 400, "acs_mismatch"},
		"acs elsewhere":           {query(t, "_a4", wikiEntity, "https://evil.example.com/acs", nil), 400, "acs_mismatch"},
		"another destination": {query(t, "_a5", wikiEntity, wikiACS, func(s string) string {
			return strings.Replace(s, ssoURL, issuerURL+"/saml/other/sso", 1)
		}), 400, "bad_request"},
		"doctype": {redirectQuery(t, `<!DOCTYPE a [<!ENTITY b "c">]><x/>`, ""), 400, "bad_request"},
		"garbage": {"SAMLRequest=%%%", 400, "bad_request"},
		"nothing": {"", 400, "bad_request"},
	}
	for name, tc := range cases {
		w := f.get(tc.q, cookies)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "SAMLResponse") || w.Header().Get("Location") != "" {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	got := strings.Join(f.failures(), " ")
	for _, reason := range []string{"bad_request", "acs_mismatch"} {
		if !strings.Contains(got, reason) {
			t.Errorf("no failure event %q in %q", reason, got)
		}
	}
	// No address in the request: the default one. The registered one in the request: it.
	if !good(f.get(query(t, "_b1", wikiEntity, wikiACS, func(s string) string {
		return strings.Replace(s, ` AssertionConsumerServiceURL="`+wikiACS+`"`, "", 1)
	}), cookies)) || !good(f.get(query(t, "_b2", wikiEntity, wikiACS, nil), cookies)) {
		t.Error("a request that is right was refused")
	}
	// Another path: the application is unknown, a disabled one the same.
	if w := f.getAt("nope", query(t, "_c1", wikiEntity, wikiACS, nil), cookies); w.Code != 404 {
		t.Errorf("unknown: %d", w.Code)
	}
	f.update(func(c *directory.SAMLClient) { c.Disabled = true })
	if w := f.get(query(t, "_c2", wikiEntity, wikiACS, nil), cookies); w.Code != 404 {
		t.Errorf("disabled: %d", w.Code)
	}
}

func TestSSOWhoMayUseTheApplication(t *testing.T) {
	f := newSSO(t)
	_, cookies := f.session()
	q := func() string { return query(t, saml.NewRequestID(), wikiEntity, wikiACS, nil) }
	f.update(func(c *directory.SAMLClient) { c.RequiredRoles = []string{"wiki-users"} })
	if w := f.get(q(), cookies); w.Code != 200 {
		t.Fatalf("a user with the role: %d", w.Code)
	}
	// Checked at every request: the role is taken away.
	if _, err := f.svc.Pool.Exec(ctx, `DELETE FROM user_roles WHERE tenant_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	if w := f.get(q(), cookies); w.Code != 403 || strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Errorf("without the role: %d", w.Code)
	}
	f.update(func(c *directory.SAMLClient) { c.RequiredRoles = nil })
	if w := f.get(q(), cookies); w.Code != 200 {
		t.Fatalf("no role needed: %d", w.Code)
	}
	if _, err := f.svc.Pool.Exec(ctx, `UPDATE users SET state = 'suspended' WHERE tenant_id = 'acme'`); err != nil {
		t.Fatal(err)
	}
	// The session of a user who was suspended is gone or refused, either way no response.
	if w := f.get(q(), cookies); strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Error("a suspended user got a response")
	}
}

func TestSSOEmailAddressNameID(t *testing.T) {
	f := newSSO(t)
	f.update(func(c *directory.SAMLClient) { c.NameIDFormat = directory.NameIDEmail })
	_, cookies := f.session()
	id := saml.NewRequestID()
	_, resp, _ := posted(t, f.get(query(t, id, wikiEntity, wikiACS, nil), cookies))
	a, err := saml.Validate(f.settings(), resp, id)
	if err != nil || a.NameID != "ada@acme.com" || a.NameIDFormat != saml.FormatEmail {
		t.Fatalf("%+v %v", a, err)
	}
	// The address changes: the application still gets the first one.
	if _, err := directory.UpdateUser(ctx, f.svc.Pool, "acme", f.user.ID, directory.Profile{Email: "ada.l@acme.com", Username: "ada", Name: "Ada"}); err != nil {
		t.Fatal(err)
	}
	if err := directory.MarkEmailVerified(ctx, f.svc.Pool, "acme", f.user.ID); err != nil {
		t.Fatal(err)
	}
	id = saml.NewRequestID()
	_, resp, _ = posted(t, f.get(query(t, id, wikiEntity, wikiACS, nil), cookies))
	if a, err = saml.Validate(f.settings(), resp, id); err != nil || a.NameID != "ada@acme.com" {
		t.Fatalf("%+v %v", a, err)
	}
	// Somebody else gets the old address: not the account of the first person.
	other, err := directory.CreateUser(ctx, f.svc.Pool, "acme", directory.NewUser{Profile: directory.Profile{Email: "ada@acme.com", Username: "ada2"}, Password: "correct horse battery"})
	if err != nil {
		t.Fatal(err)
	}
	if err := directory.MarkEmailVerified(ctx, f.svc.Pool, "acme", other.ID); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if _, err := f.sessions.Establish(ctx, w, "acme", other.ID); err != nil {
		t.Fatal(err)
	}
	if got := f.get(query(t, saml.NewRequestID(), wikiEntity, wikiACS, nil), w.Result().Cookies()); got.Code != 403 || strings.Contains(got.Body.String(), "SAMLResponse") {
		t.Errorf("%d %s", got.Code, got.Body.String())
	}
	// An address that is not verified gets nothing.
	if _, err := f.svc.Pool.Exec(ctx, `UPDATE users SET email_verified = false WHERE id = $1`, other.ID); err != nil {
		t.Fatal(err)
	}
	if got := f.get(query(t, saml.NewRequestID(), wikiEntity, wikiACS, nil), w.Result().Cookies()); got.Code != 403 {
		t.Errorf("unverified: %d", got.Code)
	}
	reasons := strings.Join(f.failures(), " ")
	if !strings.Contains(reasons, "name_id_conflict") || !strings.Contains(reasons, "email_not_verified") {
		t.Errorf("%s", reasons)
	}
}

func TestSSOForceAuthnPassiveAndStatuses(t *testing.T) {
	f := newSSO(t)
	_, cookies := f.session()
	status := func(w *httptest.ResponseRecorder, id string) string {
		_, resp, _ := posted(t, w)
		raw, err := base64.StdEncoding.DecodeString(resp)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "Assertion") {
			t.Errorf("an assertion with a status: %s", raw)
		}
		m := regexp.MustCompile(`StatusCode Value="([^"]*)"`).FindStringSubmatch(string(raw))
		if m == nil || !strings.Contains(string(raw), `InResponseTo="`+id+`"`) {
			t.Fatalf("%s", raw)
		}
		return m[1]
	}
	with := func(attr string) func(string) string {
		return func(s string) string { return strings.Replace(s, "ProtocolBinding", attr+" ProtocolBinding", 1) }
	}
	// ForceAuthn: the sign-in page again, with the wish kept.
	w := f.get(query(t, "_f1", wikiEntity, wikiACS, with(`ForceAuthn="true"`)), cookies)
	loc, _ := url.Parse(w.Header().Get("Location"))
	stored, err := f.logins.Take(ctx, "acme", loc.Query().Get("request"))
	if w.Code != 302 || err != nil || !strings.Contains(string(stored.Data), login.ReauthParam+"=1") {
		t.Fatalf("%d %v %s", w.Code, err, stored.Data)
	}
	// IsPassive with no session: NoPassive, and with one a response.
	if got := status(f.get(query(t, "_p1", wikiEntity, wikiACS, with(`IsPassive="true"`)), nil), "_p1"); got != saml.StatusNoPassive {
		t.Errorf("%s", got)
	}
	if w := f.get(query(t, "_p2", wikiEntity, wikiACS, with(`IsPassive="true"`)), cookies); !strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Error("passive with a session")
	}
	// A context that Tugra cannot give.
	ctxReq := func(s string) string {
		return strings.Replace(s, `</samlp:AuthnRequest>`, `<samlp:RequestedAuthnContext Comparison="exact"><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:X509</saml:AuthnContextClassRef></samlp:RequestedAuthnContext></samlp:AuthnRequest>`, 1)
	}
	if got := status(f.get(query(t, "_x1", wikiEntity, wikiACS, ctxReq), cookies), "_x1"); got != saml.StatusNoAuthnContext {
		t.Errorf("%s", got)
	}
	// A name format other than the registered one: an error unless AllowCreate is there.
	format := func(allow string) func(string) string {
		return func(s string) string {
			return strings.Replace(s, `<samlp:NameIDPolicy AllowCreate="true"/>`, `<samlp:NameIDPolicy Format="`+saml.FormatEmail+`"`+allow+`/>`, 1)
		}
	}
	if got := status(f.get(query(t, "_n1", wikiEntity, wikiACS, format("")), cookies), "_n1"); got != saml.StatusInvalidNameIDPolicy {
		t.Errorf("%s", got)
	}
	if w := f.get(query(t, "_n2", wikiEntity, wikiACS, format(` AllowCreate="true"`)), cookies); !strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Error("a format with AllowCreate")
	}
	// Deny answers the application as it asked.
	out := httptest.NewRecorder()
	f.ep.Deny(out, httptest.NewRequest(http.MethodGet, "/", nil), "acme", stored, "access_denied", "x")
	if got := status(out, "_f1"); got != saml.StatusAuthnFailed {
		t.Errorf("%s", got)
	}
}

func TestSSOSignedRequests(t *testing.T) {
	f := newSSO(t)
	_, cookies := f.session()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cert := selfSigned(t, key)
	f.update(func(c *directory.SAMLClient) {
		c.RequireSignedRequests, c.Certificates = true, []string{base64.StdEncoding.EncodeToString(cert)}
	})
	signed := func(q string) string {
		q += "&SigAlg=" + url.QueryEscape(saml.SigAlgRSASHA256)
		sum := sha256.Sum256([]byte(q))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		return q + "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(sig))
	}
	q := query(t, "_s1", wikiEntity, wikiACS, nil)
	if w := f.get(signed(q), cookies); !strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Fatalf("a signed request: %d %s", w.Code, w.Body.String())
	}
	for name, bad := range map[string]string{
		"unsigned":         q,
		"relay":            strings.Replace(signed(q), "relay+1", "relay+2", 1),
		"broken signature": strings.Replace(signed(q), "&Signature=", "&Signature=AAAA", 1),
	} {
		if w := f.get(bad, cookies); w.Code != 400 || strings.Contains(w.Body.String(), "SAMLResponse") {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if !strings.Contains(strings.Join(f.failures(), " "), "signature_invalid") {
		t.Error("no signature_invalid event")
	}
}

// A certificate with a short RSA key is refused at registration, and one that
// an earlier release stored verifies nothing and is named at the start.
func TestSSOWeakCertificates(t *testing.T) {
	f := newSSO(t)
	_, cookies := f.session()
	key, err := rsa.GenerateKey(rand.Reader, 1024) // NOSONAR: the test of the refusal
	if err != nil {
		t.Fatal(err)
	}
	cert := base64.StdEncoding.EncodeToString(selfSigned(t, key))
	c, err := directory.GetSAMLClient(ctx, f.svc.Pool, "acme", "wiki")
	if err != nil {
		t.Fatal(err)
	}
	c.Certificates = []string{cert}
	if err := directory.UpdateSAMLClient(ctx, f.svc.Pool, "acme", c, directory.SAMLOptions{}); !errors.Is(err, directory.ErrInvalid) {
		t.Fatalf("a weak certificate was registered: %v", err)
	}
	doc := `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://weak.example/e"><md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>` + cert + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
		`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://weak.example/acs" index="0"/></md:SPSSODescriptor></md:EntityDescriptor>`
	_, err = f.svc.Create(ctx, "acme", samlidp.Registration{SAMLClient: directory.SAMLClient{ID: "weak", Name: "Weak"}, MetadataXML: doc})
	if !errors.Is(err, directory.ErrInvalid) || !strings.Contains(err.Error(), "2048 bits") {
		t.Fatalf("metadata: %v", err)
	}

	if _, err := f.svc.Pool.Exec(ctx, `UPDATE saml_clients SET require_signed_requests = true, certificates = ARRAY[$1]`, cert); err != nil {
		t.Fatal(err)
	}
	q := query(t, "_w1", wikiEntity, wikiACS, nil) + "&SigAlg=" + url.QueryEscape(saml.SigAlgRSASHA256)
	sum := sha256.Sum256([]byte(q))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	w := f.get(q+"&Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(sig)), cookies)
	if w.Code != 400 || strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Fatalf("%d", w.Code)
	}
	if !strings.Contains(strings.Join(f.failures(), " "), "certificate_weak") {
		t.Errorf("%v", f.failures())
	}
	var logged bytes.Buffer
	if err := samlidp.WarnWeakCertificates(ctx, f.svc.Pool, slog.New(slog.NewTextHandler(&logged, nil))); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logged.String(), "tenant=acme id=wiki") {
		t.Errorf("no warning: %q", logged.String())
	}
}

// Tugra makes its own keys long enough; a stored one that is not does not sign.
func TestSignerRefusesAWeakKey(t *testing.T) {
	f := newSSO(t)
	if err := f.keys.Ensure(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 1024) // NOSONAR: the test of the refusal
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Pool.Exec(ctx, `UPDATE saml_signing_keys SET certificate = $1`, selfSigned(t, key)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.keys.Signer(ctx, "acme"); !errors.Is(err, saml.ErrWeakKey) {
		t.Errorf("signer: %v", err)
	}
}

func TestSSOExpiredCertificateFailsWithTheCause(t *testing.T) {
	f := newSSO(t)
	_, cookies := f.session()
	// The clock of the keys is six years ahead: the certificate has ended.
	f.svc.Keys.WithClock(func() time.Time { return time.Now().Add(6 * 365 * 24 * time.Hour) })
	w := f.get(query(t, "_e1", wikiEntity, wikiACS, nil), cookies)
	if w.Code != 503 || strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Errorf("%d", w.Code)
	}
	if !strings.Contains(strings.Join(f.failures(), " "), "certificate_expired") {
		t.Errorf("%v", f.failures())
	}
}

func TestSSORateLimit(t *testing.T) {
	f := newSSO(t)
	for range 200 {
		f.get("", nil)
	}
	if w := f.get("", nil); w.Code != 429 {
		t.Errorf("%d", w.Code)
	}
}

func selfSigned(t *testing.T, key *rsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wiki"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wiki"}}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestSSOAttributeLimitsAndBadValues(t *testing.T) {
	f := newSSO(t)
	f.ep.Now = time.Now
	f.update(func(c *directory.SAMLClient) {
		c.Attributes = []directory.SAMLAttribute{{Source: directory.AttrName, Name: "cn"}, {Source: directory.AttrEmailVerified, Name: "verified"}}
	})
	_, cookies := f.session()
	// A long value is cut at a character boundary, never in the middle of one.
	if _, err := f.svc.Pool.Exec(ctx, `UPDATE users SET name = $1 WHERE id = $2`, strings.Repeat("é", 2000), f.user.ID); err != nil {
		t.Fatal(err)
	}
	id := saml.NewRequestID()
	_, resp, _ := posted(t, f.get(query(t, id, wikiEntity, wikiACS, nil), cookies))
	a, err := saml.Validate(f.settings(), resp, id)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Attributes["cn"][0]; len(got) > 2048 || len(got) < 2046 || !utf8.ValidString(got) || a.Attributes["verified"][0] != "true" {
		t.Errorf("%d %v", len(got), a.Attributes["verified"])
	}
	// A value that XML cannot carry: no response, and the reason is in the audit log.
	if _, err := f.svc.Pool.Exec(ctx, `UPDATE users SET name = E'Ada\x01' WHERE id = $1`, f.user.ID); err != nil {
		t.Fatal(err)
	}
	if w := f.get(query(t, saml.NewRequestID(), wikiEntity, wikiACS, nil), cookies); w.Code != 403 || strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Errorf("%d", w.Code)
	}
	if !strings.Contains(strings.Join(f.failures(), " "), "bad_value") {
		t.Errorf("%v", f.failures())
	}
}

func TestSSOSessionWithASecondFactorAndLimits(t *testing.T) {
	f := newSSO(t)
	f.ep.Watch = suspicious.New(suspicious.Options{Pool: f.svc.Pool})
	w := httptest.NewRecorder()
	if _, err := f.sessions.EstablishFor(ctx, w, "acme", f.user.ID, sso.SignIn{AMR: []string{sso.Password, sso.MFA}}); err != nil {
		t.Fatal(err)
	}
	if got := f.get(query(t, saml.NewRequestID(), wikiEntity, wikiACS, nil), w.Result().Cookies()); !strings.Contains(got.Body.String(), "SAMLResponse") {
		t.Errorf("a session with a second factor: %d", got.Code)
	}
	// Sign-in requests are counted: one source cannot store them without end.
	limited := false
	for range 200 {
		if f.get(query(t, saml.NewRequestID(), wikiEntity, wikiACS, nil), nil).Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Error("never limited")
	}
	// A stored request that cannot be read is refused.
	out := httptest.NewRecorder()
	f.ep.Continue(out, httptest.NewRequest(http.MethodPost, "/", nil), login.Completed{Tenant: "acme", IssuerURL: issuerURL, Request: login.Request{ClientID: "wiki", Data: []byte("%zz")}, Session: sso.Session{UserID: f.user.ID}})
	if out.Code != 400 {
		t.Errorf("%d", out.Code)
	}
	out = httptest.NewRecorder()
	f.ep.Deny(out, httptest.NewRequest(http.MethodGet, "/", nil), "acme", login.Request{ClientID: "ghost", Data: []byte("saml_sso=1&acs=x")}, "", "")
	if out.Code != 400 || strings.Contains(out.Body.String(), "SAMLResponse") {
		t.Errorf("an unknown client: %d", out.Code)
	}
	if samlidp.IsRequest([]byte("%zz")) || samlidp.IsRequest([]byte("a=b")) {
		t.Error("IsRequest")
	}
}
