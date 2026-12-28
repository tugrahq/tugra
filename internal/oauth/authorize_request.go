package oauth

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/tugrahq/tugra/internal/i18n"

	"github.com/tugrahq/tugra/internal/directory"
)

// Limits of the values of an authorization request. Values that are echoed or
// stored stay small.
const (
	maxClientID    = 255
	maxState       = 512
	maxNonce       = 512
	maxScope       = 256
	maxLoginHint   = 320
	maxIDTokenHint = 8192
	maxMaxAge      = 10 // digits
	// maxMaxAgeSeconds is 100 years.
	maxMaxAgeSeconds = 100 * 365 * 24 * 3600
	// challengeLength is the length of an S256 code challenge: a SHA-256 hash
	// in unpadded base64url.
	challengeLength = 43
)

// Names of the parameters that the endpoint reads. A repeated one is refused.
var known = []string{
	"client_id", "redirect_uri", "response_type", "response_mode", "scope", "state", "nonce",
	"code_challenge", "code_challenge_method", "prompt", "max_age", "login_hint", "id_token_hint", "idp_hint",
}

// refused are the parameters the endpoint does not support, with the error that
// answers them. Discovery says so as well. claims and acr_values are not here:
// OpenID Connect makes them voluntary, so they are ignored.
var refused = []struct{ name, code, description string }{
	{"request", "request_not_supported", "request objects are not supported"},
	{"request_uri", "request_uri_not_supported", "request_uri is not supported"},
	{"registration", "registration_not_supported", "registration is not supported"},
}

// authError is a reason to refuse an authorization request. With Page set the
// redirect URI is not trusted yet, so the browser gets a page and is not
// redirected. Otherwise the error goes back to the application.
type authError struct {
	Code, Description string
	Page              bool
	// Reason is Description for the page, in the language of the user.
	Reason i18n.Msg
}

func pageError(description string, reason i18n.Msg) *authError {
	return &authError{Code: "invalid_request", Description: description, Page: true, Reason: reason}
}

func invalid(description string) *authError {
	return &authError{Code: "invalid_request", Description: description}
}

// authRequest is a request that passed the checks, or the part of one that
// can be told to the application when it did not.
type authRequest struct {
	ClientID    string
	RedirectURI string
	// State is echoed to the application. It is empty if the request had none,
	// or one that is not valid.
	State string

	Scopes        []string
	Nonce         string
	CodeChallenge string
	LoginHint     string
	IDTokenHint   string
	// IDPHint names the provider to sign in with (google, apple, microsoft, github or a slug), empty if the
	// request has none. Whether the tenant offers it is checked later.
	IDPHint string

	// ClientName and RequireConsent are those of the client.
	ClientName     string
	RequireConsent bool

	// Prompt values. None and Login are supported, Consent asks again if the
	// client requires consent and is taken as given otherwise, and
	// SelectAccount would need a screen that does not exist.
	None, Login, Consent, SelectAccount bool
	// MaxAge is how old the sign-in may be, in seconds, if HasMaxAge.
	MaxAge    int64
	HasMaxAge bool
}

// parseAuthorize checks an authorization request of client, which has been
// found by the client_id of the request. It never trusts a URL of the request
// before it has matched the registered ones: an error with Page set means
// that, and the request must not be answered with a redirect. For any other
// error the returned request has the redirect URI and the state.
func parseAuthorize(values url.Values, client directory.Client) (authRequest, *authError) {
	req := authRequest{ClientName: client.Name, RequireConsent: client.RequireConsent}
	if id, ok := single(values, "client_id"); !ok || id != client.ID || client.Disabled || !slices.Contains(client.Grants, directory.GrantAuthorizationCode) {
		return req, pageError("the application may not sign users in", i18n.M("oauth.app_not_allowed"))
	}
	requested, ok := single(values, "redirect_uri")
	uri, allowed := registeredRedirect(client.RedirectURIs, requested)
	if !ok || !allowed {
		return req, pageError("the redirect address is not registered for the application", i18n.M("oauth.redirect_not_registered"))
	}
	req.ClientID, req.RedirectURI = client.ID, uri

	// From here the redirect URI is trusted. The state goes back with every error.
	if state, ok := single(values, "state"); ok && state != "" && plainText(state, maxState) {
		req.State = state
	}
	for _, name := range known {
		if len(values[name]) > 1 {
			return req, invalid("the parameter " + name + " is repeated")
		}
	}
	for _, r := range refused {
		if _, present := values[r.name]; present {
			return req, &authError{Code: r.code, Description: r.description}
		}
	}
	if state, set := values["state"]; set && state[0] != "" && req.State == "" {
		return req, invalid("the state is not valid")
	}
	switch rt := values.Get("response_type"); {
	case rt == "":
		return req, invalid("response_type is required")
	case rt != "code":
		return req, &authError{Code: "unsupported_response_type", Description: "only response_type=code is supported"}
	}
	if mode := values.Get("response_mode"); mode != "" && mode != "query" {
		return req, invalid("only response_mode=query is supported")
	}
	var err *authError
	if req.Scopes, err = parseScopes(values.Get("scope"), client); err != nil {
		return req, err
	}
	if nonce := values.Get("nonce"); nonce != "" {
		if !plainText(nonce, maxNonce) {
			return req, invalid("the nonce is not valid")
		}
		req.Nonce = nonce
	}
	if req.CodeChallenge, err = parseChallenge(values, client); err != nil {
		return req, err
	}
	if err = parsePrompt(values.Get("prompt"), &req); err != nil {
		return req, err
	}
	if age := values.Get("max_age"); age != "" {
		n, ok := digits(age, maxMaxAge)
		if !ok {
			return req, invalid("max_age is not a number of seconds")
		}
		// Longer than any session lives, and small enough to be a duration.
		req.MaxAge, req.HasMaxAge = min(n, maxMaxAgeSeconds), true
	}
	if hint := values.Get("login_hint"); hint != "" {
		if !plainText(hint, maxLoginHint) {
			return req, invalid("the login hint is not valid")
		}
		req.LoginHint = hint
	}
	if hint := values.Get("id_token_hint"); hint != "" {
		if !tokenText(hint, maxIDTokenHint) {
			return req, invalid("the id_token_hint is not valid")
		}
		req.IDTokenHint = hint
	}
	if hint := values.Get("idp_hint"); hint != "" {
		if !fixedProviders[hint] && !directory.IsProviderSlug(hint) {
			return req, invalid(unavailableHint)
		}
		req.IDPHint = hint
	}
	return req, nil
}

// fixedProviders are the keys of the providers with fixed hosts.
var fixedProviders = map[string]bool{"google": true, "apple": true, "microsoft": true, "github": true}

// idp_hint is google, apple, microsoft, github or the slug of a generic provider. Whether the
// tenant offers it is checked when the sign-in starts.

// unavailableHint is the description of the error for an idp_hint that names a
// provider that is unknown, or not offered by the tenant.
const unavailableHint = "idp_hint names a provider that is not available"

// parseScopes checks the scope against what the client may request.
func parseScopes(scope string, client directory.Client) ([]string, *authError) {
	if scope == "" || len(scope) > maxScope {
		return nil, &authError{Code: "invalid_scope", Description: "scope is required and has to include openid"}
	}
	var scopes []string
	for _, s := range strings.Split(scope, " ") {
		if !slices.Contains(client.Scopes, s) {
			return nil, &authError{Code: "invalid_scope", Description: "a scope is not known or not allowed for the application"}
		}
		if !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	if !slices.Contains(scopes, directory.ScopeOpenID) {
		return nil, &authError{Code: "invalid_scope", Description: "scope has to include openid"}
	}
	return scopes, nil
}

// parseChallenge checks the PKCE parameters. Only S256 is accepted: plain
// protects nothing once the challenge can be seen. A public client has to send
// a challenge, and a client that sends one has to prove it at the token endpoint.
func parseChallenge(values url.Values, client directory.Client) (string, *authError) {
	challenge, method := values.Get("code_challenge"), values.Get("code_challenge_method")
	switch {
	case challenge == "" && method != "":
		return "", invalid("code_challenge_method needs a code_challenge")
	case challenge == "" && client.RequiresPKCE():
		return "", invalid("code_challenge is required")
	case challenge == "":
		return "", nil
	case method != "S256":
		return "", invalid("code_challenge_method has to be S256")
	case !validChallenge(challenge):
		return "", invalid("the code_challenge is not valid")
	}
	return challenge, nil
}

// validChallenge reports whether c is the base64url form of a SHA-256 hash.
func validChallenge(c string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c)
	return err == nil && len(c) == challengeLength && len(raw) == sha256.Size
}

// parsePrompt reads the prompt values. none cannot be combined with another.
func parsePrompt(prompt string, req *authRequest) *authError {
	if prompt == "" {
		return nil
	}
	for _, p := range strings.Split(prompt, " ") {
		switch p {
		case "none":
			req.None = true
		case "login":
			req.Login = true
		case "consent":
			req.Consent = true
		case "select_account":
			req.SelectAccount = true
		default:
			return invalid("a prompt value is not known")
		}
	}
	if req.None && (req.Login || req.Consent || req.SelectAccount) {
		return invalid("prompt=none cannot be combined with other values")
	}
	return nil
}

// hintedUser names, in a stored request, the user that the id_token_hint
// expects to sign in. It is not a parameter of the endpoint.
const hintedUser = "hinted_user"

// stored returns the request in the form that waits for a sign-in. It holds only
// what is needed to issue the code, and no secret.
func (r authRequest) stored() []byte {
	v := url.Values{"client_id": {r.ClientID}, "redirect_uri": {r.RedirectURI}, "response_type": {"code"}, "scope": {strings.Join(r.Scopes, " ")}}
	for name, value := range map[string]string{"state": r.State, "nonce": r.Nonce, "code_challenge": r.CodeChallenge} {
		if value != "" {
			v.Set(name, value)
		}
	}
	if r.CodeChallenge != "" {
		v.Set("code_challenge_method", "S256")
	}
	// Kept so that the consent page still shows after the sign-in.
	if r.Consent {
		v.Set("prompt", "consent")
	}
	return []byte(v.Encode())
}

// single returns the only value of name, "" if there is none. It is not ok if the
// parameter is repeated.
func single(values url.Values, name string) (string, bool) {
	switch v := values[name]; len(v) {
	case 0:
		return "", true
	case 1:
		return v[0], true
	}
	return "", false
}

// plainText reports whether s is valid text of at most max bytes without
// control characters.
func plainText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// tokenText reports whether s has only the characters of a JWT or a PKCE value.
func tokenText(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' && c != '~' {
			return false
		}
	}
	return true
}

// digits parses a decimal number of at most maxDigits digits and nothing else.
func digits(s string, maxDigits int) (int64, bool) {
	if s == "" || len(s) > maxDigits {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

// registeredRedirect returns the registered URI that requested stands for, and
// false if there is none. The result is built from the registered URI, never
// from the request: the only part that comes from the request is the port of a
// loopback URI, which is a number (RFC 8252, section 7.3). It is the same string
// as requested, so the token endpoint can compare it later.
func registeredRedirect(registered []string, requested string) (string, bool) {
	if !directory.RedirectURIAllowed(registered, requested) {
		return "", false
	}
	if i := slices.Index(registered, requested); i >= 0 {
		return registered[i], true
	}
	want, err := url.Parse(requested)
	if err != nil {
		return "", false
	}
	port := 0
	if p := want.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil {
			return "", false
		}
	}
	for _, r := range registered {
		have, err := url.Parse(r)
		if err != nil || have.Scheme != "http" || have.Hostname() != want.Hostname() || have.EscapedPath() != want.EscapedPath() || have.RawQuery != want.RawQuery {
			continue
		}
		host := have.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if port > 0 {
			host += ":" + strconv.Itoa(port)
		}
		have.Host = host
		if got := have.String(); got == requested {
			return got, true
		}
	}
	return "", false
}
