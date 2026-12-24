package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/secheaders"
)

const publicURL = "https://id.example.com/auth"

func get(t *testing.T, publicKeys PublicKeys, path string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	Handler(Options{PublicURL: publicURL, PublicKeys: publicKeys}, slog.New(slog.DiscardHandler)).ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

// fakeKeys knows the tenant acme and the system realm.
func fakeKeys(t *testing.T) PublicKeys {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return func(_ context.Context, tenant string) (jose.JSONWebKeySet, error) {
		if tenant != "acme" && tenant != "system" {
			return jose.JSONWebKeySet{}, keys.ErrNotFound
		}
		key := jose.JSONWebKey{Key: &private.PublicKey, KeyID: tenant + "-key", Algorithm: "RS256", Use: "sig"}
		return jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}, nil
	}
}

func TestDiscovery(t *testing.T) {
	publicKeys := fakeKeys(t)
	for path, issuer := range map[string]string{
		"/t/acme": publicURL + "/t/acme",
		"/system": publicURL + "/system",
	} {
		w := get(t, publicKeys, path+"/.well-known/openid-configuration")
		var doc struct {
			Issuer     string   `json:"issuer"`
			JWKSURI    string   `json:"jwks_uri"`
			Subjects   []string `json:"subject_types_supported"`
			Algorithms []string `json:"id_token_signing_alg_values_supported"`
			Token      string   `json:"token_endpoint"`
			Grants     []string `json:"grant_types_supported"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || w.Code != http.StatusOK {
			t.Fatalf("%s: %d %q", path, w.Code, w.Body.String())
		}
		if doc.Issuer != issuer || doc.JWKSURI != issuer+"/.well-known/jwks.json" ||
			doc.Token != issuer+"/oauth/token" || strings.Join(doc.Grants, " ") != "client_credentials refresh_token" ||
			strings.Join(doc.Subjects, " ") != "public" || strings.Join(doc.Algorithms, " ") != "RS256" {
			t.Errorf("%s: %+v", path, doc)
		}
	}
}

func TestJWKS(t *testing.T) {
	publicKeys := fakeKeys(t)
	for path, kid := range map[string]string{"/t/acme": "acme-key", "/system": "system-key"} {
		w := get(t, publicKeys, path+"/.well-known/jwks.json")
		var set jose.JSONWebKeySet
		if err := json.Unmarshal(w.Body.Bytes(), &set); err != nil || w.Code != http.StatusOK {
			t.Fatalf("%s: %d %q", path, w.Code, w.Body.String())
		}
		if len(set.Keys) != 1 || set.Keys[0].KeyID != kid || !set.Keys[0].IsPublic() {
			t.Errorf("%s: %q", path, w.Body.String())
		}
		if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "public, max-age=300" {
			t.Errorf("%s: headers %v", path, w.Header())
		}
	}
}

// The documents are for applications of other origins: the policy says so, and
// the system realm, which has no such applications, keeps them to itself.
func TestPublicDocumentsAreReadableByOtherOrigins(t *testing.T) {
	publicKeys := fakeKeys(t)
	for path, want := range map[string]string{
		"/t/acme/.well-known/openid-configuration": "cross-origin",
		"/t/acme/.well-known/jwks.json":            "cross-origin",
		"/system/.well-known/openid-configuration": "same-origin",
		"/system/.well-known/jwks.json":            "same-origin",
	} {
		w := get(t, publicKeys, path)
		if w.Code != http.StatusOK || w.Header().Get("Cross-Origin-Resource-Policy") != want {
			t.Errorf("%s: %d, Cross-Origin-Resource-Policy = %q, want %q", path, w.Code, w.Header().Get("Cross-Origin-Resource-Policy"), want)
		}
		if w.Header().Get("Permissions-Policy") != secheaders.PermissionsPolicy {
			t.Errorf("%s: Permissions-Policy = %q", path, w.Header().Get("Permissions-Policy"))
		}
	}
}

func TestDiscoveryUnknownRealm(t *testing.T) {
	publicKeys := fakeKeys(t)
	for _, path := range []string{"/t/nobody", "/t/system", "/t/UPPER", "/t/a%00b"} {
		for _, document := range []string{"/.well-known/jwks.json", "/.well-known/openid-configuration"} {
			if w := get(t, publicKeys, path+document); w.Code != http.StatusNotFound {
				t.Errorf("%s%s: %d", path, document, w.Code)
			}
		}
	}
}

func TestDiscoveryHidesFailures(t *testing.T) {
	broken := func(context.Context, string) (jose.JSONWebKeySet, error) {
		return jose.JSONWebKeySet{}, errors.New("dial tcp 10.0.0.5:5432: refused")
	}
	for _, document := range []string{"/.well-known/jwks.json", "/.well-known/openid-configuration"} {
		w := get(t, broken, "/t/acme"+document)
		if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "10.0.0.5") || w.Header().Get("Cache-Control") != "" {
			t.Errorf("%s: %d %q %v", document, w.Code, w.Body.String(), w.Header())
		}
	}
}

func TestDiscoveryNamesUserInfoOnlyWhenServed(t *testing.T) {
	handler := func(w http.ResponseWriter, _ *http.Request, _, _ string) { w.WriteHeader(http.StatusNoContent) }
	for name, userInfo := range map[string]IssuerHandler{"served": handler, "not served": nil} {
		w := httptest.NewRecorder()
		Handler(Options{PublicURL: publicURL, PublicKeys: fakeKeys(t), AdvertiseCodeFlow: true, UserInfo: userInfo, Authorize: handler}, slog.New(slog.DiscardHandler)).
			ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/t/acme/.well-known/openid-configuration", nil))
		var doc map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		_, has := doc["userinfo_endpoint"]
		if has != (userInfo != nil) {
			t.Errorf("%s: userinfo_endpoint present = %v", name, has)
		}
	}
}

func TestADocumentIsServedWhenTheOriginCannotBeChecked(t *testing.T) {
	var logs strings.Builder
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	h := Handler(Options{
		PublicURL: publicURL, PublicKeys: fakeKeys(t),
		AllowOrigin: func(context.Context, string, string) (bool, error) { return false, errors.New("database down") },
	}, logger)
	req := httptest.NewRequest(http.MethodGet, "/t/acme/.well-known/jwks.json", nil)
	req.Header.Set("Origin", "https://app.example.com")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Access-Control-Allow-Origin") != "" || w.Header().Get("Vary") != "Origin" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	if !strings.Contains(logs.String(), "database down") {
		t.Errorf("not logged: %s", logs.String())
	}
}

func TestDiscoveryNamesTheEndSessionEndpoint(t *testing.T) {
	handler := func(w http.ResponseWriter, _ *http.Request, _, _ string) { w.WriteHeader(http.StatusNoContent) }
	tests := []struct {
		name, path string
		flow       bool
		logout     IssuerHandler
		want       string
	}{
		{"served", "/t/acme", true, handler, publicURL + "/t/acme/logout"},
		{"not served", "/t/acme", true, nil, ""},
		{"no code flow", "/t/acme", false, handler, ""},
		{"system realm", "/system", true, handler, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := Handler(Options{PublicURL: publicURL, PublicKeys: fakeKeys(t), AdvertiseCodeFlow: tc.flow, Authorize: handler, Logout: tc.logout}, slog.New(slog.DiscardHandler))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path+"/.well-known/openid-configuration", nil))
			var doc map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			got, _ := doc["end_session_endpoint"].(string)
			if got != tc.want {
				t.Errorf("end_session_endpoint %q, want %q", got, tc.want)
			}
			// The endpoint exists for tenants only, and only if it is served.
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(method, tc.path+"/logout", nil))
				if served := w.Code == http.StatusNoContent; served != (tc.logout != nil && tc.path != "/system") {
					t.Errorf("%s: served = %v (%d)", method, served, w.Code)
				}
			}
		})
	}
}

func TestDiscoveryAdvertisesBackchannelLogoutOnlyWhenItIsSent(t *testing.T) {
	handler := func(w http.ResponseWriter, _ *http.Request, _, _ string) { w.WriteHeader(http.StatusNoContent) }
	for _, tc := range []struct {
		name, path string
		flow, sent bool
		want       bool
	}{
		{"tenant that sends", "/t/acme", true, true, true},
		{"tenant that does not send", "/t/acme", true, false, false},
		{"no code flow", "/t/acme", false, true, false},
		{"system realm has no clients that sign in", "/system", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := Handler(Options{PublicURL: publicURL, PublicKeys: fakeKeys(t), AdvertiseCodeFlow: tc.flow, BackchannelLogout: tc.sent, Authorize: handler}, slog.New(slog.DiscardHandler))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path+"/.well-known/openid-configuration", nil))
			var doc map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"backchannel_logout_supported", "backchannel_logout_session_supported"} {
				got, has := doc[key]
				if has != tc.want || (has && got != true) {
					t.Errorf("%s = %v (present %v), want present %v", key, got, has, tc.want)
				}
			}
		})
	}
}
