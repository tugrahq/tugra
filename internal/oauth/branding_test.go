package oauth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"image"
	"image/png"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/directory"
)

// Every page of a tenant carries its branding, and no page of another tenant
// does.
func TestBrandedPages(t *testing.T) {
	f := newAuthFixture(t)
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	settings := directory.DefaultSettings
	settings.Branding = directory.Branding{
		PageTitle: `Acme <script>alert(1)</script>`,
		Logo:      "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()),
	}
	if err := directory.UpdateSettings(context.Background(), f.pool, "acme", settings); err != nil {
		t.Fatal(err)
	}

	get := func(path string) reply {
		req, _ := http.NewRequest(http.MethodGet, f.url+path, nil)
		return send(t, req)
	}
	signIn := func(tenant string) reply {
		start := get("/t/" + tenant + "/authorize?" + url.Values{
			"client_id": {"web"}, "response_type": {"code"}, "scope": {"openid"},
			"redirect_uri":   {map[string]string{"acme": callback, "globex": "https://globex.example.com/cb"}[tenant]},
			"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
		}.Encode())
		path, ok := strings.CutPrefix(start.location(t).String(), publicURL)
		if !ok {
			t.Fatalf("no sign-in page: %d %s", start.StatusCode, start.location(t))
		}
		return get(path)
	}
	pages := func(tenant string) map[string]reply {
		return map[string]reply{
			"sign-in":        signIn(tenant),
			"signed out":     get("/t/" + tenant + "/logout"),
			"logout error":   get("/t/" + tenant + "/logout?client_id=nobody"),
			"expired":        get("/t/" + tenant + "/login?request=nothing"),
			"unknown client": get("/t/" + tenant + "/authorize?client_id=nobody"),
		}
	}
	for name, res := range pages("acme") {
		if !strings.Contains(res.body, "<p>Acme &lt;script&gt;alert(1)&lt;/script&gt;</p>") || strings.Contains(res.body, "<script") {
			t.Errorf("%s: the title is missing or not escaped:\n%s", name, res.body)
		}
		if !strings.Contains(res.body, `<img src="data:image/png;base64,`) || !strings.Contains(res.Header.Get("Content-Security-Policy"), "img-src data:") {
			t.Errorf("%s: no logo, policy %q:\n%s", name, res.Header.Get("Content-Security-Policy"), res.body)
		}
	}
	for name, res := range pages("globex") {
		if strings.Contains(res.body, "Acme") || strings.Contains(res.body, "<img") || !strings.Contains(res.body, "<h1>") {
			t.Errorf("globex %s:\n%s", name, res.body)
		}
	}
	if res := get("/t/nobody/logout"); res.StatusCode != http.StatusOK || strings.Contains(res.body, "<header") {
		t.Errorf("unknown tenant: %d\n%s", res.StatusCode, res.body)
	}
	if strings.Contains(f.logs.String(), "branding") {
		t.Errorf("logs: %s", f.logs.String())
	}
}
