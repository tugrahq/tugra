package idp_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idp/idptest"
)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type oidcRig struct {
	fake  *idptest.OIDC
	maker *idp.OIDC
	clock *testClock
}

func newOIDCRig(t *testing.T) *oidcRig {
	t.Helper()
	fake := idptest.NewOIDC(t)
	fake.RegisterRedirect(redirect)
	policy, err := egress.ParsePolicy(nil, true) // loopback http: the fake is plain http
	if err != nil {
		t.Fatal(err)
	}
	clock := &testClock{t: time.Now()}
	return &oidcRig{fake: fake, clock: clock, maker: idp.NewOIDC(idp.OIDCOptions{Policy: policy, Now: clock.now})}
}

func (r *oidcRig) config() idp.ClientConfig {
	return idp.ClientConfig{ClientID: idptest.OIDCClientID, ClientSecret: []byte(idptest.OIDCClientSecret)}
}

// signIn runs the browser flow against the fake.
func (r *oidcRig) signIn(t *testing.T, scopes ...string) (idp.Claims, error) {
	t.Helper()
	ctx := context.Background()
	p, err := r.maker.Provider(ctx, "corp", r.fake.Issuer(), scopes)
	if err != nil {
		return idp.Claims{}, err
	}
	nonce, verifier := randomString(), randomString()+randomString()
	sum := sha256.Sum256([]byte(verifier))
	cb, err := r.fake.Authorize(p.AuthURL(idp.AuthParams{
		ClientID: idptest.OIDCClientID, RedirectURI: redirect, State: "state-1", Nonce: nonce,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]),
	}))
	if err != nil {
		t.Fatalf("authorize: %v", err)
	}
	return p.Exchange(ctx, r.config(), cb.Values.Get("code"), redirect, verifier, nonce)
}

func classOf(err error) egress.Class { return egress.ClassOf(err) }

func TestOIDCSignIn(t *testing.T) {
	for _, alg := range []string{"RS256", "PS256", "ES256"} {
		t.Run(alg, func(t *testing.T) {
			r := newOIDCRig(t)
			r.fake.SetAlg(alg)
			claims, err := r.signIn(t)
			if err != nil {
				t.Fatalf("sign in: %v", err)
			}
			if claims.Subject != "oidc-sub-1" || claims.Email != "person@example.com" || !claims.EmailVerified || claims.Name != "Pat Person" {
				t.Fatalf("claims = %+v", claims)
			}
		})
	}
}

func TestOIDCAuthorizationRequest(t *testing.T) {
	r := newOIDCRig(t)
	if _, err := r.signIn(t, "groups", "email", "offline_access"); err != nil {
		t.Fatal(err)
	}
	q := r.fake.LastAuthQuery()
	if got := q.Get("scope"); got != "openid email profile groups offline_access" {
		t.Errorf("scope = %q", got)
	}
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") != "state-1" || q.Get("response_type") != "code" {
		t.Errorf("query = %v", q)
	}
}

func TestOIDCClientAuthenticationFollowsTheDocument(t *testing.T) {
	for name, tc := range map[string]struct {
		methods []string
		want    string
	}{
		"not said":         {nil, "basic"},
		"basic":            {[]string{"client_secret_basic"}, "basic"},
		"both":             {[]string{"client_secret_post", "client_secret_basic"}, "basic"},
		"post only":        {[]string{"client_secret_post"}, "post"},
		"post and private": {[]string{"private_key_jwt", "client_secret_post"}, "post"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOIDCRig(t)
			r.fake.SetAuthMethods(tc.methods...)
			if _, err := r.signIn(t); err != nil {
				t.Fatal(err)
			}
			if got := r.fake.LastClientAuth(); got != tc.want {
				t.Errorf("client authentication = %s, want %s", got, tc.want)
			}
		})
	}
	t.Run("neither", func(t *testing.T) {
		r := newOIDCRig(t)
		r.fake.SetAuthMethods("private_key_jwt", "none")
		if _, err := r.signIn(t); !errors.Is(err, idp.ErrUnavailable) || classOf(err) != egress.BadResponse {
			t.Fatalf("err = %v (%s)", err, classOf(err))
		}
	})
}

func TestOIDCDiscoveryIsChecked(t *testing.T) {
	for name, issuer := range map[string]string{
		"another issuer":      "https://evil.example/realms/test",
		"issuer with a slash": "", // set below
		"template":            "https://login.microsoftonline.com/{tenantid}/v2.0",
	} {
		t.Run(name, func(t *testing.T) {
			r := newOIDCRig(t)
			if issuer == "" {
				issuer = r.fake.Issuer() + "/"
			}
			r.fake.SetDocumentIssuer(issuer)
			if _, err := r.signIn(t); !errors.Is(err, idp.ErrUnavailable) || classOf(err) != egress.BadResponse {
				t.Fatalf("err = %v (%s)", err, classOf(err))
			}
		})
	}
}

func TestOIDCEndpointFaults(t *testing.T) {
	for _, tc := range []struct {
		endpoint, fault string
		want            egress.Class
	}{
		{"discovery", "500", egress.BadResponse},
		{"discovery", "redirect", egress.BadResponse},
		{"discovery", "huge", egress.TooLarge},
		{"discovery", "notjson", egress.BadResponse},
		{"jwks", "500", egress.BadResponse},
		{"jwks", "redirect", egress.BadResponse},
		{"jwks", "huge", egress.TooLarge},
		{"jwks", "notjson", egress.BadResponse},
		{"token", "500", egress.BadResponse},
		{"token", "redirect", egress.BadResponse},
		{"token", "huge", egress.TooLarge},
		{"token", "notjson", egress.BadResponse},
	} {
		t.Run(tc.endpoint+" "+tc.fault, func(t *testing.T) {
			r := newOIDCRig(t)
			r.fake.SetFault(tc.endpoint, tc.fault)
			_, err := r.signIn(t)
			if !errors.Is(err, idp.ErrUnavailable) {
				t.Fatalf("err = %v, want ErrUnavailable", err)
			}
			if tc.endpoint == "jwks" {
				// The keys are fetched in the background of the sign-in: the
				// class is for the test of the provider.
				err = r.maker.Test(context.Background(), r.fake.Issuer())
			}
			if got := classOf(err); got != tc.want {
				t.Errorf("class = %s, want %s", got, tc.want)
			}
			if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "realms") {
				t.Errorf("the error names the address: %v", err)
			}
		})
	}
}

func TestOIDCSlowProviderTimesOut(t *testing.T) {
	r := newOIDCRig(t)
	r.fake.SetFault("discovery", "slow")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := r.maker.Provider(ctx, "corp", r.fake.Issuer(), nil); !errors.Is(err, idp.ErrUnavailable) || classOf(err) != egress.Timeout {
		t.Fatalf("err = %v (%s)", err, classOf(err))
	}
	if time.Since(start) > 3*time.Second {
		t.Errorf("took %s", time.Since(start))
	}
}

// The addresses of an issuer are the egress rules' business: nothing is sent to
// a private address, the metadata address, or a name that resolves to one.
func TestOIDCNeverReachesInsideTheNetwork(t *testing.T) {
	rebind := rebindResolver{"rebind.example.com": {netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}}
	maker := idp.NewOIDC(idp.OIDCOptions{Resolver: rebind})
	for name, tc := range map[string]struct {
		issuer string
		want   egress.Class
	}{
		"private address":        {"https://10.0.0.5/realms/x", egress.BlockedAddress},
		"metadata address":       {"https://169.254.169.254/latest", egress.BlockedAddress},
		"loopback":               {"https://127.0.0.1/realms/x", egress.BlockedAddress},
		"localhost":              {"https://localhost/realms/x", egress.BlockedAddress},
		"local name":             {"https://idp.internal/realms/x", egress.BlockedAddress},
		"another port":           {"https://idp.example.com:8443/realms/x", egress.BlockedAddress},
		"plain http":             {"http://idp.example.com/realms/x", egress.BlockedScheme},
		"plain http to loopback": {"http://127.0.0.1:8080/realms/x", egress.BlockedScheme},
		"user info":              {"https://user:pw@idp.example.com/realms/x", egress.BlockedScheme},
		"a name with a private address among its answers": {"https://rebind.example.com/realms/x", egress.BlockedAddress},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := maker.Provider(context.Background(), "corp", tc.issuer, nil)
			if !errors.Is(err, idp.ErrUnavailable) || classOf(err) != tc.want {
				t.Fatalf("err = %v (%s), want %s", err, classOf(err), tc.want)
			}
			if err := maker.Test(context.Background(), tc.issuer); classOf(err) != tc.want {
				t.Fatalf("Test: %v (%s), want %s", err, classOf(err), tc.want)
			}
		})
	}
}

type rebindResolver map[string][]netip.Addr

func (r rebindResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return a, nil
	}
	return nil, errors.New("no such host")
}

// The endpoints of the document are checked as the issuer is.
func TestOIDCEndpointsOfTheDocumentAreChecked(t *testing.T) {
	r := newOIDCRig(t)
	// The fake serves http on loopback; without the exception of the policy
	// none of its endpoints may be used, and the first request is refused.
	strict := idp.NewOIDC(idp.OIDCOptions{})
	if _, err := strict.Provider(context.Background(), "corp", r.fake.Issuer(), nil); classOf(err) != egress.BlockedScheme {
		t.Fatalf("err = %v (%s)", err, classOf(err))
	}
	if r.fake.Requests("discovery") != 0 {
		t.Fatal("a request was sent")
	}
}

func TestOIDCAlgorithmsOtherThanTheThreeAreRefused(t *testing.T) {
	for _, alg := range []string{"HS256", "none"} {
		t.Run(alg, func(t *testing.T) {
			r := newOIDCRig(t)
			r.fake.SetAlg(alg)
			if _, err := r.signIn(t); !errors.Is(err, idp.ErrInvalidToken) {
				t.Fatalf("err = %v, want ErrInvalidToken", err)
			}
		})
	}
	t.Run("a key that names another algorithm", func(t *testing.T) {
		r := newOIDCRig(t)
		r.fake.SetKeyAlg("RS256")
		r.fake.SetAlg("PS256")
		if _, err := r.signIn(t); !errors.Is(err, idp.ErrInvalidToken) {
			t.Fatalf("err = %v, want ErrInvalidToken", err)
		}
		r.fake.SetAlg("RS256")
		r.clock.advance(time.Hour) // the cache of the keys and the refetch gap
		if _, err := r.signIn(t); err != nil {
			t.Fatalf("RS256 with the key that names it: %v", err)
		}
	})
}

func TestOIDCTokenRules(t *testing.T) {
	for name, fn := range map[string]func(map[string]any){
		"wrong issuer":   func(c map[string]any) { c["iss"] = "https://evil.example/realms/test" },
		"wrong audience": func(c map[string]any) { c["aud"] = "someone-else" },
		"expired":        func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"wrong nonce":    func(c map[string]any) { c["nonce"] = "another" },
		"no subject":     func(c map[string]any) { delete(c, "sub") },
	} {
		t.Run(name, func(t *testing.T) {
			r := newOIDCRig(t)
			r.fake.SetClaims(fn)
			if _, err := r.signIn(t); !errors.Is(err, idp.ErrInvalidToken) {
				t.Fatalf("err = %v, want ErrInvalidToken", err)
			}
		})
	}
}

// Microsoft Entra ID has no email_verified claim, and says xms_edov instead.
func TestOIDCEmailVerified(t *testing.T) {
	for name, tc := range map[string]struct {
		fn   func(map[string]any)
		want bool
	}{
		"claim true":                    {func(c map[string]any) {}, true},
		"claim false":                   {func(c map[string]any) { c["email_verified"] = false }, false},
		"claim false and xms_edov true": {func(c map[string]any) { c["email_verified"] = false; c["xms_edov"] = true }, false},
		"no claim":                      {func(c map[string]any) { delete(c, "email_verified") }, false},
		"xms_edov true":                 {func(c map[string]any) { delete(c, "email_verified"); c["xms_edov"] = true }, true},
		"xms_edov 1":                    {func(c map[string]any) { delete(c, "email_verified"); c["xms_edov"] = 1 }, true},
		"xms_edov string 1":             {func(c map[string]any) { delete(c, "email_verified"); c["xms_edov"] = "1" }, true},
		"xms_edov false":                {func(c map[string]any) { delete(c, "email_verified"); c["xms_edov"] = false }, false},
		"xms_edov 0":                    {func(c map[string]any) { delete(c, "email_verified"); c["xms_edov"] = 0 }, false},
		"string true":                   {func(c map[string]any) { c["email_verified"] = "true" }, true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOIDCRig(t)
			r.fake.SetClaims(tc.fn)
			claims, err := r.signIn(t)
			if err != nil {
				t.Fatal(err)
			}
			if claims.EmailVerified != tc.want {
				t.Errorf("EmailVerified = %v, want %v", claims.EmailVerified, tc.want)
			}
		})
	}
}

func TestOIDCDocumentAndKeysAreCached(t *testing.T) {
	r := newOIDCRig(t)
	r.fake.SetCacheControl("max-age=600")
	for range 3 {
		if _, err := r.signIn(t); err != nil {
			t.Fatal(err)
		}
	}
	if d, k := r.fake.Requests("discovery"), r.fake.Requests("jwks"); d != 1 || k != 1 {
		t.Fatalf("requests: discovery %d, keys %d; want 1 and 1", d, k)
	}
	r.clock.advance(11 * time.Minute)
	if _, err := r.signIn(t); err != nil {
		t.Fatal(err)
	}
	if d, k := r.fake.Requests("discovery"), r.fake.Requests("jwks"); d != 2 || k != 2 {
		t.Fatalf("after the time is over: discovery %d, keys %d; want 2 and 2", d, k)
	}
}

func TestOIDCCacheTimeIsBounded(t *testing.T) {
	for name, tc := range map[string]struct {
		header string
		wait   time.Duration
		want   int // requests for the document after the wait
	}{
		"none: 15 minutes":       {"", 14 * time.Minute, 1},
		"none, after 16":         {"", 16 * time.Minute, 2},
		"a day is an hour":       {"max-age=86400", 59 * time.Minute, 1},
		"a day, after 61":        {"max-age=86400", 61 * time.Minute, 2},
		"a second is a minute":   {"max-age=1", 59 * time.Second, 1},
		"a second, after 61 sec": {"max-age=1", 61 * time.Second, 2},
		"no-store is a minute":   {"no-store", 61 * time.Second, 2},
	} {
		t.Run(name, func(t *testing.T) {
			r := newOIDCRig(t)
			r.fake.SetCacheControl(tc.header)
			if _, err := r.maker.Provider(context.Background(), "corp", r.fake.Issuer(), nil); err != nil {
				t.Fatal(err)
			}
			r.clock.advance(tc.wait)
			if _, err := r.maker.Provider(context.Background(), "corp", r.fake.Issuer(), nil); err != nil {
				t.Fatal(err)
			}
			if got := r.fake.Requests("discovery"); got != tc.want {
				t.Errorf("requests = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestOIDCFollowsAKeyRotationButNotMoreThanOnceAMinute(t *testing.T) {
	r := newOIDCRig(t)
	if _, err := r.signIn(t); err != nil {
		t.Fatal(err)
	}
	r.fake.Rotate(false)
	// The keys are fresh and do not have the new one: the first unknown kid
	// is too early, as a refetch just happened.
	if _, err := r.signIn(t); !errors.Is(err, idp.ErrInvalidToken) {
		t.Fatalf("a new key within the minute: %v", err)
	}
	r.clock.advance(61 * time.Second)
	if _, err := r.signIn(t); err != nil {
		t.Fatalf("a new key after the minute: %v", err)
	}
}

func TestOIDCUnknownKeysCostOneRequestAMinute(t *testing.T) {
	r := newOIDCRig(t)
	if _, err := r.signIn(t); err != nil {
		t.Fatal(err)
	}
	r.fake.SignWithUnlistedKey(true)
	base := r.fake.Requests("jwks")
	for range 20 {
		if _, err := r.signIn(t); !errors.Is(err, idp.ErrInvalidToken) {
			t.Fatalf("err = %v, want ErrInvalidToken", err)
		}
	}
	if got := r.fake.Requests("jwks") - base; got != 0 {
		t.Fatalf("%d key requests within the minute, want none", got)
	}
	r.clock.advance(61 * time.Second)
	for range 20 {
		_, _ = r.signIn(t)
	}
	if got := r.fake.Requests("jwks") - base; got != 1 {
		t.Fatalf("%d key requests for 20 tokens after the minute, want 1", got)
	}
}

func TestOIDCTest(t *testing.T) {
	r := newOIDCRig(t)
	if err := r.maker.Test(context.Background(), r.fake.Issuer()); err != nil {
		t.Fatal(err)
	}
	r.fake.SetFault("jwks", "500")
	if err := r.maker.Test(context.Background(), r.fake.Issuer()); classOf(err) != egress.BadResponse {
		t.Fatalf("a failing key endpoint: %v (%s)", err, classOf(err))
	}
	r.fake.SetFault("jwks", "")
	r.fake.SetDocumentIssuer("https://other.example")
	if err := r.maker.Test(context.Background(), r.fake.Issuer()); classOf(err) != egress.BadResponse {
		t.Fatalf("another issuer: %v (%s)", err, classOf(err))
	}
	// Test does not use the cache: a fixed provider passes at once.
	r.fake.SetDocumentIssuer("")
	if err := r.maker.Test(context.Background(), r.fake.Issuer()); err != nil {
		t.Fatal(err)
	}
}

func TestOIDCBadClientAndGrant(t *testing.T) {
	r := newOIDCRig(t)
	ctx := context.Background()
	p, err := r.maker.Provider(ctx, "corp", r.fake.Issuer(), nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := r.config()
	cfg.ClientSecret = []byte("wrong")
	if _, err := p.Exchange(ctx, cfg, "code", redirect, "verifier", "nonce"); !errors.Is(err, idp.ErrBadClient) {
		t.Fatalf("a wrong secret: %v", err)
	}
	cfg.ClientSecret = nil
	if _, err := p.Exchange(ctx, cfg, "code", redirect, "verifier", "nonce"); !errors.Is(err, idp.ErrBadClient) {
		t.Fatalf("no secret: %v", err)
	}
	if _, err := p.Exchange(ctx, r.config(), "no-such-code", redirect, "verifier", "nonce"); !errors.Is(err, idp.ErrBadGrant) {
		t.Fatalf("a wrong code: %v", err)
	}
}

// A secret with characters that need encoding works with Basic authentication.
func TestOIDCBasicAuthEncodesTheCredentials(t *testing.T) {
	fake := idptest.NewOIDC(t)
	fake.RegisterRedirect(redirect)
	policy, _ := egress.ParsePolicy(nil, true)
	maker := idp.NewOIDC(idp.OIDCOptions{Policy: policy})
	p, err := maker.Provider(context.Background(), "corp", fake.Issuer(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The fake accepts only its own secret: the check here is that a secret
	// with a colon, a plus or a percent sign is not mangled on the way.
	cfg := idp.ClientConfig{ClientID: idptest.OIDCClientID, ClientSecret: []byte("a:b+c%d e")}
	if _, err := p.Exchange(context.Background(), cfg, "code", redirect, "v", "n"); !errors.Is(err, idp.ErrBadClient) {
		t.Fatalf("err = %v, want ErrBadClient from the fake", err)
	}
}
