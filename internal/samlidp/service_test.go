package samlidp_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/samlidp"
)

const spMetadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://wiki.example.com/sp">
<SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://wiki.example.com/acs" index="0" isDefault="true"/>
</SPSSODescriptor></EntityDescriptor>`

type fetcher struct{ doc string }

func (f fetcher) Fetch(context.Context, string) ([]byte, error) { return []byte(f.doc), nil }

func TestServiceRegistersFromMetadataAndDescribesTugra(t *testing.T) {
	pool, keys, _ := setup(t)
	svc := &samlidp.Service{Pool: pool, Keys: keys, Fetcher: fetcher{spMetadata}}

	c, err := svc.Create(ctx, "acme", samlidp.Registration{SAMLClient: directory.SAMLClient{ID: "wiki"}, MetadataURL: "https://wiki.example.com/md"})
	if err != nil || c.EntityID != "https://wiki.example.com/sp" || c.DefaultACS != "https://wiki.example.com/acs" || c.MetadataURL == "" || c.MetadataReadAt.IsZero() {
		t.Fatalf("%+v %v", c, err)
	}
	// By-hand fields do not mix with metadata; nor do the two sources.
	for _, r := range []samlidp.Registration{
		{SAMLClient: directory.SAMLClient{ID: "a", EntityID: "https://x.example.com"}, MetadataXML: spMetadata},
		{SAMLClient: directory.SAMLClient{ID: "a"}, MetadataXML: spMetadata, MetadataURL: "https://wiki.example.com/md"},
		{SAMLClient: directory.SAMLClient{ID: "a"}, MetadataXML: "<nothing/>"},
	} {
		if _, err := svc.Create(ctx, "acme", r); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("%+v: %v", r, err)
		}
	}
	// No refresh: an update without metadata keeps what is stored and counts changes.
	up, change, err := svc.Update(ctx, "acme", samlidp.Registration{SAMLClient: directory.SAMLClient{
		ID: "wiki", EntityID: "https://wiki.example.com/other", ACSURLs: []string{"https://wiki.example.com/acs", "https://wiki.example.com/acs2"},
		DefaultACS: "https://wiki.example.com/acs"}})
	if err != nil || !change.EntityIDChanged || change.ACSAdded != 1 || change.ACSGone != 0 || up.MetadataURL == "" {
		t.Fatalf("%+v %+v %v", up, change, err)
	}

	issuer := "https://tugra.example.com/t/acme"
	doc, err := svc.Metadata(ctx, "acme", issuer, "wiki")
	if err != nil || !strings.Contains(string(doc), `entityID="`+issuer+`/saml/metadata"`) || !strings.Contains(string(doc), issuer+"/saml/wiki/sso") {
		t.Fatalf("%s %v", doc, err)
	}
	if _, err := svc.Metadata(ctx, "acme", issuer, "ghost"); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("%v", err)
	}

	ep := &samlidp.Endpoint{Service: svc, Limiter: ratelimit.New(pool, make([]byte, 32)), ClientIP: clientip.New(nil), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	get := func(id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/saml/"+id+"/idp-metadata", nil)
		r.SetPathValue("client", id)
		w := httptest.NewRecorder()
		ep.Metadata(w, r, "acme", issuer)
		return w
	}
	if w := get("wiki"); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Type"), "samlmetadata") {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	if w := get("ghost"); w.Code != 404 {
		t.Errorf("unknown client: %d", w.Code)
	}
	// A disabled client answers like an unknown one.
	cl, _ := directory.GetSAMLClient(ctx, pool, "acme", "wiki")
	cl.Disabled = true
	if err := directory.UpdateSAMLClient(ctx, pool, "acme", cl, directory.SAMLOptions{}); err != nil {
		t.Fatal(err)
	}
	if w := get("wiki"); w.Code != 404 {
		t.Errorf("disabled client: %d", w.Code)
	}
	for range 200 {
		get("ghost")
	}
	if w := get("ghost"); w.Code != 429 || w.Header().Get("Retry-After") == "" {
		t.Errorf("limit: %d", w.Code)
	}
}

func TestMetadataEndpointErrors(t *testing.T) {
	pool, keys, _ := setup(t)
	svc := &samlidp.Service{Pool: pool, Keys: keys}
	limiter := ratelimit.New(pool, make([]byte, 32))
	ep := &samlidp.Endpoint{Service: svc, Limiter: limiter, ClientIP: clientip.New(nil), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	get := func(client string) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.SetPathValue("client", client)
		w := httptest.NewRecorder()
		ep.Metadata(w, r, "acme", "https://t.example/t/acme")
		return w.Code
	}
	if c := get(strings.Repeat("a", 65)); c != 404 {
		t.Errorf("long id: %d", c)
	}
	if c := get(""); c != 404 {
		t.Errorf("no id: %d", c)
	}
	pool.Close()
	if c := get("wiki"); c != 500 {
		t.Errorf("a limiter that cannot count: %d", c)
	}
}
