package idptest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Credentials that the generic provider accepts.
const (
	OIDCClientID     = "oidc-client-for-tests"
	OIDCClientSecret = "oidc-secret-for-tests"
)

// OIDC is a fake generic OpenID Connect provider, such as Keycloak or Entra ID:
// a discovery document, an authorization endpoint, a token endpoint and a JWKS
// below one issuer, served over plain http on a loopback address. Use it with an
// egress.Policy that allows loopback http. It signs ID tokens with RS256, ES256,
// PS256 or, to be refused, HS256 and none, and a test changes the claims and
// breaks one rule at a time.
//
// It is a test helper only. Nothing in a release build uses it.
type OIDC struct {
	srv  *httptest.Server
	base string

	mu        sync.Mutex
	users     map[string]User // by tenant, "" for everybody else
	alg       string
	claims    func(map[string]any)
	methods   []string // token_endpoint_auth_methods_supported; nil omits it
	issuerDoc string   // the issuer that the document says; empty is the real one
	published []int    // indexes of the RSA keys that are published
	signing   int
	nextKey   int
	keyAlg    string // alg that the published RSA keys name
	maxAge    string // Cache-Control of the document and the keys; empty omits it
	counts    map[string]int
	faults    map[string]string
	redirects []string
	codes     map[string]*oidcCode
	lastAuth  string
	lastQuery url.Values
	ec        *ecdsa.PrivateKey
	unlisted  bool
}

type oidcCode struct {
	clientID, redirect, nonce, challenge string
	user                                 User
	authTime, used                       bool
}

// NewOIDC starts the fake. The server is closed when the test ends.
func NewOIDC(tb testing.TB) *OIDC {
	tb.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	o := &OIDC{
		users:     map[string]User{"": {Subject: "oidc-sub-1", Email: "person@example.com", Name: "Pat Person", EmailVerified: true}},
		alg:       "RS256",
		published: []int{0}, nextKey: 1,
		maxAge: "max-age=300", counts: map[string]int{}, faults: map[string]string{}, codes: map[string]*oidcCode{}, ec: ec,
	}
	o.srv = httptest.NewServer(o.handler())
	o.base = o.srv.URL
	tb.Cleanup(o.srv.Close)
	return o
}

// Issuer is the issuer of the provider. It has a path, like Keycloak and Entra.
func (o *OIDC) Issuer() string { return o.base + "/realms/test" }

// SetUser sets who signs in. With a tenant it is for the sign-ins of that tenant
// (the tenant of the redirect URI), so that tests that run together do not meet.
func (o *OIDC) SetUser(tenant string, u User) {
	o.mu.Lock()
	o.users[tenant] = u
	o.mu.Unlock()
}

// SetAlg sets the algorithm that ID tokens are signed with: RS256 (the default),
// ES256, PS256, HS256 or none.
func (o *OIDC) SetAlg(alg string) { o.mu.Lock(); o.alg = alg; o.mu.Unlock() }

// SetClaims sets a function that changes the claims of every ID token before it
// is signed (nil removes it).
func (o *OIDC) SetClaims(fn func(map[string]any)) { o.mu.Lock(); o.claims = fn; o.mu.Unlock() }

// SetAuthMethods sets token_endpoint_auth_methods_supported of the document. No
// value leaves the field out.
func (o *OIDC) SetAuthMethods(m ...string) { o.mu.Lock(); o.methods = m; o.mu.Unlock() }

// SetDocumentIssuer makes the document say another issuer than the real one.
func (o *OIDC) SetDocumentIssuer(iss string) { o.mu.Lock(); o.issuerDoc = iss; o.mu.Unlock() }

// SetKeyAlg makes the published RSA keys name an algorithm ("RS256").
func (o *OIDC) SetKeyAlg(alg string) { o.mu.Lock(); o.keyAlg = alg; o.mu.Unlock() }

// SetCacheControl sets the Cache-Control header of the document and the keys.
func (o *OIDC) SetCacheControl(v string) { o.mu.Lock(); o.maxAge = v; o.mu.Unlock() }

// SetFault makes an endpoint ("discovery", "jwks", "token") misbehave: "500",
// "redirect" (to a private address), "huge", "slow" or "notjson". "" ends it.
func (o *OIDC) SetFault(endpoint, fault string) {
	o.mu.Lock()
	o.faults[endpoint] = fault
	o.mu.Unlock()
}

// SignWithUnlistedKey makes the fake sign with a key that its JWKS never has.
func (o *OIDC) SignWithUnlistedKey(on bool) { o.mu.Lock(); o.unlisted = on; o.mu.Unlock() }

// Rotate makes a new RSA key the signing key and publishes it. With retireOld
// the keys that were published before are removed from the JWKS.
func (o *OIDC) Rotate(retireOld bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.signing = o.nextKey
	o.nextKey++
	if retireOld {
		o.published = []int{o.signing}
	} else {
		o.published = append(o.published, o.signing)
	}
}

// RegisterRedirect registers a redirect URI. The authorization endpoint refuses any other.
func (o *OIDC) RegisterRedirect(uri string) {
	o.mu.Lock()
	o.redirects = append(o.redirects, uri)
	o.mu.Unlock()
}

// Requests is how many requests an endpoint ("discovery", "auth", "token",
// "jwks") has had.
func (o *OIDC) Requests(endpoint string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.counts[endpoint]
}

// LastClientAuth is how the last token request sent the client secret: "basic"
// or "post".
func (o *OIDC) LastClientAuth() string { o.mu.Lock(); defer o.mu.Unlock(); return o.lastAuth }

// LastAuthQuery is the query of the last authorization request.
func (o *OIDC) LastAuthQuery() url.Values { o.mu.Lock(); defer o.mu.Unlock(); return o.lastQuery }

// Authorize does what the browser does at the authorization URL when the person
// approves, and returns where the browser would go next.
func (o *OIDC) Authorize(authURL string) (Callback, error) {
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(authURL)
	if err != nil {
		return Callback{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusSeeOther && resp.StatusCode != http.StatusFound {
		return Callback{}, fmt.Errorf("idptest: authorization answered %d: %s", resp.StatusCode, body)
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		return Callback{}, err
	}
	q := u.Query()
	u.RawQuery = ""
	return Callback{Method: http.MethodGet, URL: u.String(), Values: q}, nil
}

func (o *OIDC) count(endpoint string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.counts[endpoint]++
	return o.faults[endpoint]
}

func (o *OIDC) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/realms/test/.well-known/openid-configuration", o.discovery)
	mux.HandleFunc("/realms/test/auth", o.auth)
	mux.HandleFunc("/realms/test/token", o.token)
	mux.HandleFunc("/realms/test/keys", o.keys)
	mux.HandleFunc("/moved", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

// fault answers for an endpoint that misbehaves and says whether it did.
func (o *OIDC) fault(w http.ResponseWriter, r *http.Request, f string) bool {
	switch f {
	case "500":
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
	case "redirect":
		http.Redirect(w, r, "//10.0.0.1/moved", http.StatusFound)
	case "huge":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("x", 2<<20)+`"}`)
	case "slow":
		sleep(r, 10*time.Second)
		return false
	case "notjson":
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html>not json</html>")
	default:
		return false
	}
	return true
}

func (o *OIDC) cacheHeader(w http.ResponseWriter) {
	o.mu.Lock()
	v := o.maxAge
	o.mu.Unlock()
	if v != "" {
		w.Header().Set("Cache-Control", v)
	}
}

func (o *OIDC) discovery(w http.ResponseWriter, r *http.Request) {
	if o.fault(w, r, o.count("discovery")) {
		return
	}
	o.mu.Lock()
	iss, methods := o.issuerDoc, o.methods
	o.mu.Unlock()
	if iss == "" {
		iss = o.Issuer()
	}
	doc := map[string]any{
		"issuer": iss, "authorization_endpoint": o.Issuer() + "/auth", "token_endpoint": o.Issuer() + "/token", "jwks_uri": o.Issuer() + "/keys",
		"response_types_supported": []string{"code"}, "id_token_signing_alg_values_supported": []string{"RS256", "ES256", "PS256"},
	}
	if methods != nil {
		doc["token_endpoint_auth_methods_supported"] = methods
	}
	o.cacheHeader(w)
	writeJSON(w, http.StatusOK, doc)
}

func (o *OIDC) keys(w http.ResponseWriter, r *http.Request) {
	if o.fault(w, r, o.count("jwks")) {
		return
	}
	o.mu.Lock()
	published := append([]int(nil), o.published...)
	alg := o.keyAlg
	o.mu.Unlock()
	var keys []jose.JSONWebKey
	for _, i := range published {
		keys = append(keys, jose.JSONWebKey{Key: &rsaKey(i).PublicKey, KeyID: oidcRSAKid(i), Use: "sig", Algorithm: alg})
	}
	keys = append(keys, jose.JSONWebKey{Key: &o.ec.PublicKey, KeyID: "oidc-ec", Use: "sig"})
	o.cacheHeader(w)
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func oidcRSAKid(i int) string { return fmt.Sprintf("oidc-rsa-%d", i) }

// registered returns the registered redirect address that equals uri, or "".
// The caller uses the stored value, never the text of the request.
func (o *OIDC) registered(uri string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, r := range o.redirects {
		if r == uri {
			return r
		}
	}
	return ""
}

func (o *OIDC) userFor(redirect string) User {
	if u, err := url.Parse(redirect); err == nil {
		if rest, ok := strings.CutPrefix(u.Path, "/t/"); ok {
			tenant, _, _ := strings.Cut(rest, "/")
			if per, ok := o.users[tenant]; ok {
				return per
			}
		}
	}
	return o.users[""]
}

func (o *OIDC) auth(w http.ResponseWriter, r *http.Request) {
	o.count("auth")
	q := r.URL.Query()
	o.mu.Lock()
	o.lastQuery = q
	o.mu.Unlock()
	fail := func(msg string) { http.Error(w, "fake provider: "+msg, http.StatusBadRequest) }
	target := o.registered(q.Get("redirect_uri"))
	switch {
	case q.Get("client_id") != OIDCClientID:
		fail("unknown client_id")
		return
	case q.Get("response_type") != "code":
		fail("response_type must be code")
		return
	case target == "":
		fail("redirect_uri is not registered (OIDC.RegisterRedirect)")
		return
	case q.Get("state") == "" || q.Get("nonce") == "":
		fail("state and nonce are required")
		return
	case q.Get("code_challenge") == "" || q.Get("code_challenge_method") != "S256":
		fail("PKCE with S256 is required")
		return
	case !strings.Contains(" "+q.Get("scope")+" ", " openid "):
		fail("the scope has to have openid")
		return
	}
	value := randomToken()
	o.mu.Lock()
	o.codes[value] = &oidcCode{clientID: q.Get("client_id"), redirect: target, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), user: o.userFor(target), authTime: q.Get("max_age") != ""}
	o.mu.Unlock()
	redirect, err := url.Parse(target)
	if err != nil {
		fail("bad redirect_uri")
		return
	}
	rq := redirect.Query()
	rq.Set("code", value)
	rq.Set("state", q.Get("state"))
	redirect.RawQuery = rq.Encode()
	w.Header().Set("Location", redirect.String())
	w.WriteHeader(http.StatusSeeOther)
}

// clientAuth reads the credentials of the token request and says how they came.
func clientAuth(r *http.Request, form url.Values) (id, secret, how string) {
	if user, pass, ok := r.BasicAuth(); ok {
		id, _ = url.QueryUnescape(user)
		secret, _ = url.QueryUnescape(pass)
		return id, secret, "basic"
	}
	return form.Get("client_id"), form.Get("client_secret"), "post"
}

func (o *OIDC) token(w http.ResponseWriter, r *http.Request) {
	if o.fault(w, r, o.count("token")) {
		return
	}
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	form := r.PostForm
	if form.Get("grant_type") != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	id, secret, how := clientAuth(r, form)
	o.mu.Lock()
	o.lastAuth = how
	o.mu.Unlock()
	if id != OIDCClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(OIDCClientSecret)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_client"})
		return
	}
	o.mu.Lock()
	c := o.codes[form.Get("code")]
	if c != nil && c.used {
		c = nil
	} else if c != nil {
		c.used = true
	}
	o.mu.Unlock()
	if c == nil || c.redirect != form.Get("redirect_uri") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant"})
		return
	}
	sum := sha256.Sum256([]byte(form.Get("code_verifier")))
	if form.Get("code_verifier") == "" || subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(c.challenge)) != 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_grant", "error_description": "PKCE verification failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": "fake-access-token-" + randomToken(), "token_type": "Bearer", "expires_in": 3600, "id_token": o.idToken(c.user, c.nonce, c.authTime),
	})
}

// IDToken signs an ID token for a person with the settings that are on.
func (o *OIDC) IDToken(u User, nonce string) string { return o.idToken(u, nonce, false) }

// idToken is IDToken with auth_time, which a provider has to send when the
// request had max_age.
func (o *OIDC) idToken(u User, nonce string, authTime bool) string {
	o.mu.Lock()
	alg, fn, signing := o.alg, o.claims, o.signing
	if o.unlisted {
		signing = o.nextKey
	}
	o.mu.Unlock()
	now := time.Now()
	claims := map[string]any{
		"iss": o.Issuer(), "aud": OIDCClientID, "sub": u.Subject, "nonce": nonce,
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
	if u.Email != "" {
		claims["email"] = u.Email
		claims["email_verified"] = u.EmailVerified
	}
	if u.Name != "" {
		claims["name"] = u.Name
	}
	if authTime {
		claims["auth_time"] = time.Now().Unix()
	}
	if fn != nil {
		fn(claims)
	}
	hdr := map[string]any{"alg": alg, "typ": "JWT", "kid": oidcRSAKid(signing)}
	switch alg {
	case "none":
		return b64(mustJSON(hdr)) + "." + b64(mustJSON(claims)) + "."
	case "HS256":
		// The confusion attack: an HMAC with a public value as the secret.
		in := b64(mustJSON(hdr)) + "." + b64(mustJSON(claims))
		mac := hmac.New(sha256.New, []byte(OIDCClientSecret))
		mac.Write([]byte(in))
		return in + "." + b64(mac.Sum(nil))
	}
	var key any = rsaKey(signing)
	kid := oidcRSAKid(signing)
	if alg == "ES256" {
		key, kid = o.ec, "oidc-ec"
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(alg), Key: jose.JSONWebKey{Key: key, KeyID: kid}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		panic(err)
	}
	obj, err := signer.Sign(mustJSON(claims))
	if err != nil {
		panic(err)
	}
	token, err := obj.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return token
}
