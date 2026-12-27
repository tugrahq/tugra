package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/i18n"
)

func FuzzParseAuthorize(f *testing.F) {
	base := "client_id=web&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&response_type=code&scope=openid+profile&state=xyz"
	challenge := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	for _, seed := range []string{
		base, "", "%", "client_id=web", base + "&nonce=n&prompt=none&max_age=0&login_hint=a%40b",
		base + "&code_challenge=" + challenge + "&code_challenge_method=S256", base + "&code_challenge=" + challenge + "&code_challenge_method=plain",
		base + "&request=x", base + "&request_uri=x", base + "&claims=%7B%7D", base + "&acr_values=1", base + "&registration=1",
		base + "&state=%00", base + "&prompt=none+login", base + "&max_age=-1", base + "&max_age=99999999999999999999",
		base + "&id_token_hint=a.b.c", base + "&client_id=other", base + "&redirect_uri=https%3A%2F%2Fevil.example.com",
		"client_id=web&redirect_uri=http%3A%2F%2F127.0.0.1%3A99%2Fcb&response_type=code&scope=openid&code_challenge=" + challenge + "&code_challenge_method=S256",
		"client_id=web&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb%23x", "scope=" + strings.Repeat("a", 1000),
	} {
		f.Add(seed)
	}
	clients := []directory.Client{
		{ID: "web", Grants: []string{directory.GrantAuthorizationCode}, RedirectURIs: []string{"https://app.example.com/cb", "http://127.0.0.1/cb"}, Scopes: []string{"openid", "profile"}},
		{ID: "web", Public: true, Grants: []string{directory.GrantAuthorizationCode}, RedirectURIs: []string{"https://app.example.com/cb"}, Scopes: []string{"openid"}},
	}
	f.Fuzz(func(t *testing.T, query string) {
		values, err := url.ParseQuery(query)
		if err != nil {
			return
		}
		for _, client := range clients {
			req, perr := parseAuthorize(values, client)
			if perr != nil {
				if perr.Code == "" || perr.Description == "" {
					t.Fatalf("an error without a code or description: %+v", perr)
				}
				if perr.Page && (req.RedirectURI != "" && !directory.RedirectURIAllowed(client.RedirectURIs, req.RedirectURI)) {
					t.Fatalf("page error with an untrusted redirect URI %q", req.RedirectURI)
				}
				// Whatever goes back to the application was checked first.
				if !perr.Page && !directory.RedirectURIAllowed(client.RedirectURIs, req.RedirectURI) {
					t.Fatalf("error for the untrusted redirect URI %q", req.RedirectURI)
				}
				if req.State != "" && !plainText(req.State, maxState) {
					t.Fatalf("state %q echoed", req.State)
				}
				continue
			}
			if values.Get("client_id") != client.ID || client.Disabled || len(values["redirect_uri"]) != 1 || values.Get("redirect_uri") != req.RedirectURI ||
				!directory.RedirectURIAllowed(client.RedirectURIs, req.RedirectURI) {
				t.Fatalf("accepted %q", query)
			}
			if !slices.Contains(req.Scopes, "openid") || slices.ContainsFunc(req.Scopes, func(s string) bool { return !slices.Contains(client.Scopes, s) }) {
				t.Fatalf("scopes %v", req.Scopes)
			}
			if values.Get("response_type") != "code" || (req.CodeChallenge == "") != (values.Get("code_challenge") == "") ||
				(req.CodeChallenge != "" && (values.Get("code_challenge_method") != "S256" || !validChallenge(req.CodeChallenge))) ||
				(client.RequiresPKCE() && req.CodeChallenge == "") {
				t.Fatalf("accepted a request with the wrong response type or challenge: %q", query)
			}
			if req.None && (req.Login || req.Consent || req.SelectAccount) {
				t.Fatalf("prompt none with others: %q", query)
			}
			for _, name := range []string{"request", "request_uri", "registration"} {
				if values.Has(name) {
					t.Fatalf("accepted %s", name)
				}
			}
			// What waits for a sign-in comes back as the same request.
			again, perr := parseAuthorize(mustParse(t, req.stored()), client)
			if perr != nil || again.RedirectURI != req.RedirectURI || again.State != req.State || again.Nonce != req.Nonce ||
				again.CodeChallenge != req.CodeChallenge || !slices.Equal(again.Scopes, req.Scopes) {
				t.Fatalf("stored request %q does not parse back: %+v %+v", req.stored(), again, perr)
			}
		}
	})
}

func mustParse(t *testing.T, raw []byte) url.Values {
	t.Helper()
	v, err := url.ParseQuery(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func FuzzRequestValues(f *testing.F) {
	for _, seed := range []string{"client_id=web&scope=openid", "", "%", "a=1&a=2", "\x00=\x00", strings.Repeat("a=b&", 100)} {
		f.Add(seed, "application/x-www-form-urlencoded")
	}
	f.Add("a=1", "multipart/form-data; boundary=x")
	f.Add("a=1", "application/x-www-form-urlencoded; charset=\x00")
	f.Fuzz(func(t *testing.T, body, contentType string) {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		values, ok := requestValues(w, r, i18n.M("common.cannot_sign_in"))
		switch {
		case ok && values == nil:
			t.Fatal("no values for an accepted form")
		case !ok && (w.Code < 400 || w.Header().Get("Location") != ""):
			t.Fatalf("a refused form got status %d", w.Code)
		}
	})
}

func TestRegisteredRedirect(t *testing.T) {
	registered := []string{"https://app.example.com/cb", "https://app.example.com/cb?x=1", "http://127.0.0.1/cb", "http://[::1]:8000/cb", "http://localhost:9/a%20b"}
	tests := []struct {
		requested string
		ok        bool
	}{
		{"https://app.example.com/cb", true},
		{"https://app.example.com/cb?x=1", true},
		{"https://app.example.com/cb?x=2", false},
		{"https://app.example.com:444/cb", false},
		{"http://127.0.0.1/cb", true},
		{"http://127.0.0.1:5123/cb", true},
		{"http://127.0.0.1:5123/other", false},
		{"http://127.0.0.1:0/cb", false},
		{"http://127.0.0.1:99999/cb", false},
		{"http://[::1]/cb", true},
		{"http://[::1]:5123/cb", true},
		{"http://[::2]:5123/cb", false},
		{"http://localhost:1234/a%20b", true},
		{"http://localhost:1234/a b", false},
		{"https://127.0.0.1:5123/cb", false},
		{"http://evil.example.com/cb", false},
		{"", false},
	}
	for _, tc := range tests {
		got, ok := registeredRedirect(registered, tc.requested)
		if ok != tc.ok || (ok && got != tc.requested) {
			t.Errorf("registeredRedirect(%q) = %q, %v", tc.requested, got, ok)
		}
	}
}

func FuzzPKCE(f *testing.F) {
	good := "a-verifier-of-at-least-43-characters-0123456789"
	sum := sha256.Sum256([]byte(good))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	for _, seed := range []struct{ challenge, verifier string }{
		{challenge, good}, {challenge, ""}, {"", ""}, {"", good}, {challenge, good + "!"}, {challenge, strings.Repeat("a", 129)},
		{"x", "y"}, {challenge, "\x00"}, {challenge, strings.ToUpper(good)},
	} {
		f.Add(seed.challenge, seed.verifier, false)
	}
	f.Fuzz(func(t *testing.T, challenge, verifier string, required bool) {
		if !pkceOK(challenge, verifier, required) {
			return
		}
		// What passes has the form of RFC 7636 and matches.
		if challenge == "" {
			if verifier != "" || required {
				t.Fatalf("passed without a challenge: %q required %v", verifier, required)
			}
			return
		}
		sum := sha256.Sum256([]byte(verifier))
		if len(verifier) < minVerifier || len(verifier) > maxVerifier || !verifierChars(verifier) || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			t.Fatalf("passed %q for %q", verifier, challenge)
		}
	})
}

func FuzzOriginAllowed(f *testing.F) {
	for _, seed := range []string{"https://app.example.com", "null", "", "https://app.example.com:8443", "http://[::1]:3000", "https://APP.example.com", "https://a@b.example.com", "%", "https://app.example.com/cb"} {
		f.Add(seed)
	}
	registered := []string{"https://app.example.com/cb", "http://[::1]:3000/cb", "http://localhost:3000/x", "not a uri", "/relative"}
	f.Fuzz(func(t *testing.T, origin string) {
		if !originAllowed(registered, origin) {
			return
		}
		// An allowed origin is exactly an origin that a redirect URI has.
		if origin == "" || origin != originOf(origin) || !slices.ContainsFunc(registered, func(u string) bool { return originOf(u) == origin }) {
			t.Fatalf("allowed %q", origin)
		}
	})
}

// FuzzUserInfoToken feeds the Authorization header and the token to the checks
// of the UserInfo endpoint. Nothing that is not signed with the key of the
// issuer is accepted, and nothing panics.
func FuzzUserInfoToken(f *testing.F) {
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	key := jose.JSONWebKey{Key: &private.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{key}}
	for _, seed := range []string{
		"", "Bearer", "Bearer ", "Bearer a.b.c", "bearer x", "Bearer  x", "Bearer x y", "Basic x", "Bearer \x00", "Bearer ..",
		"Bearer eyJhbGciOiJub25lIiwidHlwIjoiYXQrand0In0.e30.", "Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6ImF0K2p3dCIsImtpZCI6ImsifQ.e30.AAAA",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, header string) {
		raw, ok := bearerOf(header)
		if ok && (raw == "" || strings.ContainsAny(raw, " \t")) {
			t.Fatalf("token %q from %q", raw, header)
		}
		if _, err := verifyAccessToken(set, "https://id.example.com/t/acme", raw, time.Now()); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	})
}

func FuzzParseLogout(f *testing.F) {
	for _, seed := range []string{
		"", "%", "id_token_hint=a.b.c&client_id=web&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fbye&state=xyz",
		"state=%00", "state=a%0Ab", "client_id=web&client_id=web", "id_token_hint=" + strings.Repeat("a", 9000),
		"post_logout_redirect_uri=" + strings.Repeat("a", 3000), "id_token_hint=a+b", "id_token_hint=%C3%A9", "state=%FF",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, query string) {
		values, err := url.ParseQuery(query)
		if err != nil {
			return
		}
		req, problem := parseLogout(values)
		if problem != nil {
			return
		}
		// What is accepted is short, printable and used once.
		if !plainText(req.ClientID, maxClientID) || !plainText(req.RedirectURI, maxLogoutURI) || !plainText(req.State, maxState) ||
			req.IDTokenHint != "" && !tokenText(req.IDTokenHint, maxIDTokenHint) {
			t.Fatalf("accepted %+v", req)
		}
		for _, name := range []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state"} {
			if len(values[name]) > 1 {
				t.Fatalf("accepted the repeated %s", name)
			}
		}
	})
}

// A redirect URI that is accepted is the requested string, and it goes where a
// registered one goes: only the port of a loopback URI may differ.
func FuzzRegisteredRedirect(f *testing.F) {
	const registered = "https://app.example.com/cb?x=1"
	const loopback = "http://127.0.0.1/cb"
	for _, seed := range []string{
		"", registered, loopback, "http://127.0.0.1:5123/cb", "http://127.0.0.1:0/cb", "http://127.0.0.1@evil.example.com/cb",
		"http://127.0.0.1:1@evil.example.com/cb", "http://127.0.0.1/cb#f", "http://127.0.0.1/cb?", "http://127.0.0.1/%63b",
		"https://app.example.com.evil.com/cb?x=1", "https://app.example.com/cb/../x", "http://[::1]:5/cb", "HTTP://127.0.0.1:5/cb",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, requested string) {
		got, ok := registeredRedirect([]string{registered, loopback}, requested)
		if !ok {
			return
		}
		if got != requested {
			t.Fatalf("accepted %q as %q", requested, got)
		}
		u, err := url.Parse(got)
		if err != nil || u.User != nil || u.Fragment != "" {
			t.Fatalf("accepted %q: %v", got, err)
		}
		if got != registered && (u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.EscapedPath() != "/cb" || u.RawQuery != "") {
			t.Fatalf("accepted %q, which is not registered", got)
		}
	})
}
