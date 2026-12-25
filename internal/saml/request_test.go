package saml_test

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/saml"
)

func TestAuthnRequest(t *testing.T) {
	r := saml.Request{ID: saml.NewRequestID(), SPEntityID: `https://sp.example.com/a&b"<`, ACSURL: "https://sp.example.com/acs", SSOURL: "https://idp.example.com/sso", Now: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC), ForceAuthn: true}
	doc, err := saml.AuthnRequest(r)
	if err != nil {
		t.Fatal(err)
	}
	s := string(doc)
	for _, want := range []string{`ID="` + r.ID + `"`, `IssueInstant="2030-01-02T03:04:05Z"`, `ForceAuthn="true"`, `Destination="https://idp.example.com/sso"`, `https://sp.example.com/a&amp;b&#34;&lt;`} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s in %s", want, s)
		}
	}
	r.ForceAuthn = false
	if doc, _ := saml.AuthnRequest(r); strings.Contains(string(doc), "ForceAuthn") {
		t.Error("ForceAuthn without a reason")
	}
	for name, bad := range map[string]saml.Request{"no id": {SPEntityID: "a", ACSURL: "b", SSOURL: "c"}, "no sso": {ID: "x", SPEntityID: "a", ACSURL: "b"}} {
		if _, err := saml.AuthnRequest(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if a, b := saml.NewRequestID(), saml.NewRequestID(); a == b || !strings.HasPrefix(a, "_") || len(a) != 33 {
		t.Errorf("ids %q %q", a, b)
	}
}

func TestRedirectURL(t *testing.T) {
	doc := []byte("<samlp:AuthnRequest/>")
	got, err := saml.RedirectURL("https://idp.example.com/sso?tenant=1", doc, "relay")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(got)
	q := u.Query()
	if q.Get("tenant") != "1" || q.Get("RelayState") != "relay" {
		t.Errorf("query %v", q)
	}
	raw, _ := base64.StdEncoding.DecodeString(q.Get("SAMLRequest"))
	back, _ := io.ReadAll(flate.NewReader(bytes.NewReader(raw)))
	if !bytes.Equal(back, doc) {
		t.Errorf("request %q", back)
	}
	if _, err := saml.RedirectURL("/relative", doc, "r"); err == nil {
		t.Error("a relative address")
	}
}

func TestIdentity(t *testing.T) {
	a := func(format, id string, attrs map[string][]string) saml.Assertion {
		return saml.Assertion{NameID: id, NameIDFormat: format, Attributes: attrs}
	}
	tests := map[string]struct {
		in      saml.Assertion
		names   saml.AttributeNames
		want    saml.Identity
		wantErr bool
	}{
		"name id and mail":     {a("", "u1", map[string][]string{"mail": {"a@example.com"}, "displayName": {"A"}}), saml.AttributeNames{}, saml.Identity{Subject: "u1", Email: "a@example.com", Name: "A"}, false},
		"email format":         {a(saml.FormatEmail, "a@example.com", nil), saml.AttributeNames{}, saml.Identity{Subject: "a@example.com", Email: "a@example.com"}, false},
		"named attributes":     {a("", "u1", map[string][]string{"x": {"b@example.com"}, "n": {"B"}, "s": {"sub"}, "mail": {"o@example.com"}}), saml.AttributeNames{Email: "x", Name: "n", Subject: "s"}, saml.Identity{Subject: "sub", Email: "b@example.com", Name: "B"}, false},
		"transient":            {a(saml.FormatTransient, "t", nil), saml.AttributeNames{}, saml.Identity{}, true},
		"transient with attr":  {a(saml.FormatTransient, "t", map[string][]string{"s": {"sub"}}), saml.AttributeNames{Subject: "s"}, saml.Identity{Subject: "sub"}, false},
		"missing subject attr": {a("", "u", nil), saml.AttributeNames{Subject: "s"}, saml.Identity{}, true},
		"padded name id":       {a("", " u ", nil), saml.AttributeNames{}, saml.Identity{}, true},
		"control in name id":   {a("", "u\x00", nil), saml.AttributeNames{}, saml.Identity{}, true},
		"long subject":         {a("", strings.Repeat("a", saml.MaxSubject+1), nil), saml.AttributeNames{}, saml.Identity{}, true},
		"not an address":       {a("", "u", map[string][]string{"email": {"Ada <a@example.com>"}}), saml.AttributeNames{}, saml.Identity{Subject: "u"}, false},
		"address with a name":  {a("", "u", map[string][]string{"email": {"nobody"}}), saml.AttributeNames{}, saml.Identity{Subject: "u"}, false},
		"long address":         {a("", "u", map[string][]string{"email": {strings.Repeat("a", 250) + "@example.com"}}), saml.AttributeNames{}, saml.Identity{Subject: "u"}, false},
		"claim uri":            {a("", "u", map[string][]string{"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress": {"c@example.com"}}), saml.AttributeNames{}, saml.Identity{Subject: "u", Email: "c@example.com"}, false},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := tc.in.Identity(tc.names)
			if (err != nil) != tc.wantErr || (err == nil && got != tc.want) {
				t.Errorf("got %+v %v, want %+v err %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestFetcher(t *testing.T) {
	policy, err := egress.ParsePolicy(nil, true)
	if err != nil {
		t.Fatal(err)
	}
	var seen []egress.Class
	f := saml.NewFetcher(policy, func(_ string, c egress.Class) { seen = append(seen, c) }, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			_, _ = io.WriteString(w, "<doc/>")
		case "/big":
			_, _ = w.Write(bytes.Repeat([]byte("a"), saml.MaxMetadata+10))
		case "/redirect":
			http.Redirect(w, r, "http://10.0.0.1/", http.StatusFound)
		default:
			http.Error(w, "no", 404)
		}
	}))
	t.Cleanup(srv.Close)
	body, err := f.Fetch(context.Background(), srv.URL+"/ok")
	if err != nil || string(body) != "<doc/>" {
		t.Fatalf("ok: %q %v", body, err)
	}
	for _, p := range []string{"/missing", "/big", "/redirect"} {
		if _, err := f.Fetch(context.Background(), srv.URL+p); err == nil {
			t.Errorf("%s accepted", p)
		}
	}
	for _, raw := range []string{"ftp://x.example.com/m", "http://[::1", "file:///etc/passwd"} {
		if _, err := f.Fetch(context.Background(), raw); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
	if err := f.CheckURL("https://idp.example.com/m"); err != nil {
		t.Errorf("CheckURL: %v", err)
	}
}
