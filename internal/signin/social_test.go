package signin_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/idp/idptest"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/onetime"
)

// observed collects the results that the native sign-in counted.
type observed struct {
	mu   sync.Mutex
	list []string
}

func (o *observed) add(provider, result string) {
	o.mu.Lock()
	o.list = append(o.list, provider+"/"+result)
	o.mu.Unlock()
}

func (o *observed) all() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.list)
}

const (
	iosApp    = "com.example.app"
	androidID = "android.apps.example"
)

// enable gives acme a provider that the fake accepts, with the audiences of the apps.
func (f fixture) enable(t *testing.T, provider string, signUp bool) {
	t.Helper()
	cc := f.fake.Config(provider)
	extra := []string{iosApp}
	if provider == "google" {
		extra = []string{androidID}
	}
	err := f.idps.Put(context.Background(), "acme", idpstore.Config{
		Provider: provider, ClientID: cc.ClientID, Enabled: true, AllowSignUp: signUp, AdditionalClientIDs: extra,
		ClientSecret: cc.ClientSecret, TeamID: cc.TeamID, KeyID: cc.KeyID, PrivateKey: cc.PrivateKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	// ada is no administrator here: an administrator is not linked by address.
	if err := directory.RemoveRole(context.Background(), f.pool, "acme", f.ada.ID, "operator"); err != nil && !errors.Is(err, directory.ErrNotFound) {
		t.Fatal(err)
	}
	// The addresses of the users are verified, or linking would clean the
	// accounts up (see TestNativeLinkingRules).
	f.exec(t, "UPDATE users SET email_verified = true WHERE tenant_id = 'acme'")
}

// nonce asks for a nonce as the backend.
func (f fixture) nonce(t *testing.T, provider string) string {
	t.Helper()
	res := f.post(t, "/t/acme/sign-in/social/nonce", "backend", map[string]any{"provider": provider})
	n, _ := res.body["nonce"].(string)
	if res.status != http.StatusOK || n == "" || res.body["expires_in"] != float64(300) {
		t.Fatalf("nonce: %d %s", res.status, res.raw)
	}
	return n
}

// native is one native sign-in: the nonce, the token that the SDK would give
// the app for it, and the call of the backend.
type native struct {
	provider string
	user     idptest.User
	// token mods
	audience string
	azp      *string
	// tokenNonce is what the SDK put in the token, "" for the nonce itself.
	tokenNonce string
	// extra fields of the request
	body map[string]any
}

func hashed(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func (f fixture) signInNative(t *testing.T, n native) response {
	t.Helper()
	nonce := f.nonce(t, n.provider)
	return f.signInNativeWith(t, n, nonce)
}

func (f fixture) signInNativeWith(t *testing.T, n native, nonce string) response {
	t.Helper()
	inToken := n.tokenNonce
	if inToken == "" {
		inToken = nonce
		if n.provider == "apple" {
			inToken = hashed(nonce) // what the SDK of Apple is given
		}
	}
	user := n.user
	if user.Subject == "" {
		user = idptest.User{Subject: n.provider + "-sub-1", Email: "ada@acme.com", EmailVerified: true, Name: "Ada L", HostedDomain: "acme.com"}
	}
	token := f.fake.NativeToken(n.provider, idptest.NativeToken{User: user, Nonce: inToken, Audience: n.audience, AuthorizedParty: n.azp})
	body := map[string]any{"provider": n.provider, "id_token": token, "nonce": nonce}
	for k, v := range n.body {
		body[k] = v
	}
	return f.post(t, "/t/acme/sign-in/social", "backend", body)
}

func failedWith(t *testing.T, name string, res response, status int, code string) {
	t.Helper()
	if res.status != status || res.body["error"] != code {
		t.Fatalf("%s: %d %s, want %d %s", name, res.status, res.raw, status, code)
	}
	noTokens(t, name, res)
}

func TestNativeSignInOfAnExistingUser(t *testing.T) {
	for _, provider := range []string{"google", "apple"} {
		t.Run(provider, func(t *testing.T) {
			f := newFixture(t)
			f.enable(t, provider, false)
			res := f.signInNative(t, native{provider: provider})
			if res.status != http.StatusOK || res.body["status"] != "authenticated" || res.body["token_type"] != "Bearer" || res.body["refresh_token"] == nil {
				t.Fatalf("%d %s", res.status, res.raw)
			}
			claims := claimsFor(t, res)
			if claims["sub"] != f.ada.Subject() || claims["idp"] != provider || claims["client_id"] != "backend" || claims["aud"] != "billing-api" {
				t.Errorf("claims %v", claims)
			}
			if got := amrOf(t, res); len(got) != 1 || got[0] != "fed" {
				t.Errorf("amr = %v", got)
			}
			// The session repeats how the user signed in, also after a refresh.
			refreshed := f.refresh(t, "backend", res.body["refresh_token"].(string))
			if rc := claimsFor(t, refreshed); rc["idp"] != provider || rc["amr"].([]any)[0] != "fed" {
				t.Errorf("refreshed claims %v", rc)
			}
			// The identity is linked to ada, who had a password and a verified address.
			var linked int
			if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM user_identities WHERE tenant_id = 'acme' AND user_id = $1 AND provider = $2`, f.ada.ID, provider).Scan(&linked); err != nil || linked != 1 {
				t.Errorf("identities = %d, %v", linked, err)
			}
			if got := f.observed.all(); !slices.Equal(got, []string{provider + "/success"}) {
				t.Errorf("observed %v", got)
			}
		})
	}
}

// No link by address to an administrator, nor for a Google address that Google
// is not the authority for. The backend gets the same answer for both.
func TestNativeSignInDoesNotLinkEveryAddress(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", true)
	f.enable(t, "apple", true)
	third := idptest.User{Subject: "g-third", Email: "ada@acme.com", EmailVerified: true}
	failedWith(t, "third-party address", f.signInNative(t, native{provider: "google", user: third}), http.StatusForbidden, "account_exists")
	if err := directory.AssignRole(context.Background(), f.pool, "acme", f.ada.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	for _, provider := range []string{"google", "apple"} {
		failedWith(t, provider+" administrator", f.signInNative(t, native{provider: provider}), http.StatusForbidden, "account_exists")
	}
	var reasons []any
	for _, e := range f.events(t, "acme") {
		if e.Action == "user.sign_in" {
			reasons = append(reasons, e.Details["reason"])
		}
	}
	if !slices.Equal(reasons, []any{"account_exists", "account_privileged", "account_privileged"}) {
		t.Errorf("reasons %v", reasons)
	}
	var linked int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM user_identities`).Scan(&linked); err != nil || linked != 0 {
		t.Errorf("identities = %d, %v", linked, err)
	}
}

func TestNativeSignInAudit(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", true)
	res := f.signInNative(t, native{provider: "google", user: idptest.User{Subject: "new-1", Email: "new@acme.com", EmailVerified: true, HostedDomain: "acme.com", Name: "New Person"}})
	if res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	events := f.events(t, "acme")
	if got := actions(events); !slices.Equal(got, []string{"user.create/success", "identity.link/success", "user.sign_in/success"}) {
		t.Fatalf("events %v", got)
	}
	signIn := events[2]
	if signIn.Details["via"] != "social" || signIn.Details["idp"] != "google" || signIn.Details["client"] != "backend" {
		t.Errorf("sign-in event %+v", signIn.Details)
	}
	// The token and the nonce are in no event and no log.
	token := ""
	for _, e := range events {
		if strings.Contains(fmt.Sprint(e.Details), "eyJ") {
			t.Errorf("a token in event %+v", e)
		}
	}
	_ = token
	if strings.Contains(f.logs.String(), "eyJ") {
		t.Error("a token in the logs")
	}
}

func TestNativeSignInCreatesAUserOnlyWithSignUp(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	stranger := idptest.User{Subject: "new-1", Email: "new@acme.com", EmailVerified: true, HostedDomain: "acme.com", Name: "New Person"}
	failedWith(t, "sign-up off", f.signInNative(t, native{provider: "google", user: stranger}), http.StatusForbidden, "sign_up_disabled")
	f.enable(t, "google", true)
	res := f.signInNative(t, native{provider: "google", user: stranger})
	if res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	u, err := directory.UserByEmail(context.Background(), f.pool, "acme", "new@acme.com")
	if err != nil || u.Name != "New Person" || claimsFor(t, res)["sub"] != u.Subject() {
		t.Fatalf("user %+v, %v", u, err)
	}
}

func TestNativeAppleNameIsCleanedAndOnlyForANewUser(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "apple", true)
	long := "Grace\x00 \u202eHopper" + strings.Repeat("x", 600)
	res := f.signInNative(t, native{provider: "apple", user: idptest.User{Subject: "ap-1", Email: "grace.new@acme.com", EmailVerified: true}, body: map[string]any{"name": long}})
	if res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	u, err := directory.UserByEmail(context.Background(), f.pool, "acme", "grace.new@acme.com")
	if err != nil || !strings.HasPrefix(u.Name, "Grace") || strings.ContainsAny(u.Name, "\x00\u202e") || len([]rune(u.Name)) > 200 {
		t.Fatalf("name %q, %v", u.Name, err)
	}
	// A name that is too long for a request is refused.
	failedWith(t, "huge name", f.signInNative(t, native{provider: "apple", body: map[string]any{"name": strings.Repeat("n", 2000)}}), http.StatusBadRequest, "invalid_request")
	// An existing user keeps the name that it has.
	if res := f.signInNative(t, native{provider: "apple", body: map[string]any{"name": "Somebody Else"}}); res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if u, _ := directory.UserByEmail(context.Background(), f.pool, "acme", "ada@acme.com"); u.Name != "Ada Lovelace" {
		t.Errorf("the name of ada is %q", u.Name)
	}
}

func TestNativeAudiences(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	f.enable(t, "apple", false)
	none := ""
	web := idptest.GoogleClientID
	stranger := "stranger.example"
	for name, c := range map[string]struct {
		n  native
		ok bool
	}{
		"google: web client":                  {native{provider: "google"}, true},
		"google: android app is aud":          {native{provider: "google", audience: androidID, azp: &none}, true},
		"google: web aud, android azp":        {native{provider: "google", audience: web, azp: &[]string{androidID}[0]}, true},
		"google: android aud, web azp":        {native{provider: "google", audience: androidID, azp: &web}, true},
		"google: another audience":            {native{provider: "google", audience: stranger, azp: &none}, false},
		"google: our audience, azp of others": {native{provider: "google", audience: androidID, azp: &stranger}, false},
		"apple: services id":                  {native{provider: "apple"}, true},
		"apple: bundle id":                    {native{provider: "apple", audience: iosApp}, true},
		"apple: another audience":             {native{provider: "apple", audience: stranger}, false},
	} {
		res := f.signInNative(t, c.n)
		if c.ok && res.status != http.StatusOK {
			t.Errorf("%s: %d %s", name, res.status, res.raw)
		}
		if !c.ok {
			failedWith(t, name, res, http.StatusUnauthorized, "invalid_id_token")
		}
	}
}

func TestNativeTokenDefectsAreRefused(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	for _, d := range []idptest.Defect{idptest.Expired, idptest.BadSignature, idptest.AlgNone, idptest.AlgHS256, idptest.WrongIssuer, idptest.NoSubject, idptest.UnknownKid, idptest.IssuedInFuture} {
		f.fake.Clear()
		f.fake.Set(d)
		nonce := f.nonce(t, "google")
		res := f.signInNativeWith(t, native{provider: "google"}, nonce)
		f.fake.Clear()
		failedWith(t, string(d), res, http.StatusUnauthorized, "invalid_id_token")
		// A refused token does not use up the nonce: the backend may try again.
		if res := f.signInNativeWith(t, native{provider: "google"}, nonce); res.status != http.StatusOK {
			t.Errorf("%s: the nonce was used up: %d %s", d, res.status, res.raw)
		}
	}
}

func TestNativeKeysOfTheProviderNotAvailable(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	f.fake.Set(idptest.JWKS500)
	failedWith(t, "keys down", f.signInNative(t, native{provider: "google"}), http.StatusServiceUnavailable, "provider_unavailable")
}

func TestNativeNonce(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	f.enable(t, "apple", false)
	// The token has to carry the nonce that was issued.
	failedWith(t, "other nonce in the token", f.signInNative(t, native{provider: "google", tokenNonce: "something-else"}), http.StatusUnauthorized, "invalid_id_token")
	failedWith(t, "hash of the nonce at google", f.signInNative(t, native{provider: "google", tokenNonce: "x"}), http.StatusUnauthorized, "invalid_id_token")
	f.fake.Set(idptest.NoNonce)
	failedWith(t, "no nonce in the token", f.signInNative(t, native{provider: "google"}), http.StatusUnauthorized, "invalid_id_token")
	f.fake.Clear()
	// The nonce is required, and has to be one that was issued.
	token := f.fake.NativeToken("google", idptest.NativeToken{User: idptest.User{Subject: "s", Email: "ada@acme.com", EmailVerified: true, HostedDomain: "acme.com"}, Nonce: "invented"})
	failedWith(t, "no nonce", f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "id_token": token}), http.StatusBadRequest, "invalid_request")
	failedWith(t, "invented nonce", f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "id_token": token, "nonce": "invented"}), http.StatusBadRequest, "invalid_nonce")
	failedWith(t, "malformed nonce", f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "id_token": token, "nonce": strings.Repeat("A", 43)}), http.StatusBadRequest, "invalid_nonce")

	// A nonce is for one provider, one client and one use.
	google := f.nonce(t, "google")
	failedWith(t, "nonce of google at apple", f.signInNativeWith(t, native{provider: "apple"}, google), http.StatusBadRequest, "invalid_nonce")
	mine := f.nonce(t, "google")
	other := f.post(t, "/t/acme/sign-in/social", "ops", map[string]any{
		"provider": "google", "nonce": mine,
		"id_token": f.fake.NativeToken("google", idptest.NativeToken{User: idptest.User{Subject: "s", Email: "ada@acme.com", EmailVerified: true, HostedDomain: "acme.com"}, Nonce: mine}),
	})
	failedWith(t, "nonce of another client", other, http.StatusBadRequest, "invalid_nonce")
	if res := f.signInNativeWith(t, native{provider: "google"}, mine); res.status != http.StatusOK {
		t.Fatalf("the nonce of the client does not work: %d %s", res.status, res.raw)
	}
	failedWith(t, "nonce used twice", f.signInNativeWith(t, native{provider: "google"}, mine), http.StatusBadRequest, "invalid_nonce")

	// A nonce that is too old is refused.
	old := f.nonce(t, "google")
	f.exec(t, "UPDATE one_time_tokens SET expires_at = now() - interval '1 second' WHERE purpose = 'social_native_nonce'")
	failedWith(t, "expired nonce", f.signInNativeWith(t, native{provider: "google"}, old), http.StatusBadRequest, "invalid_nonce")

	// Apple's token may carry the nonce itself too.
	nonce := f.nonce(t, "apple")
	if res := f.signInNativeWith(t, native{provider: "apple", tokenNonce: nonce}, nonce); res.status != http.StatusOK {
		t.Errorf("raw nonce at apple: %d %s", res.status, res.raw)
	}
}

func TestNativeTokenIsAcceptedOnce(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	nonce := f.nonce(t, "google")
	user := idptest.User{Subject: "g-1", Email: "ada@acme.com", EmailVerified: true, HostedDomain: "acme.com"}
	token := f.fake.NativeToken("google", idptest.NativeToken{User: user, Nonce: nonce})
	body := map[string]any{"provider": "google", "id_token": token, "nonce": nonce}
	if res := f.post(t, "/t/acme/sign-in/social", "backend", body); res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	// The same token again, with a fresh nonce that the token does not carry,
	// and with the nonce that is used up.
	body["nonce"] = f.nonce(t, "google")
	failedWith(t, "replay with a new nonce", f.post(t, "/t/acme/sign-in/social", "backend", body), http.StatusUnauthorized, "invalid_id_token")
	body["nonce"] = nonce
	failedWith(t, "replay", f.post(t, "/t/acme/sign-in/social", "backend", body), http.StatusBadRequest, "invalid_nonce")
	// The hash is kept until the token expires, in the database.
	var n int
	if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM one_time_tokens WHERE purpose = 'social_native_token' AND expires_at > now() + interval '30 minutes'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("kept hashes = %d, %v", n, err)
	}
}

// A token that was seen is refused even with a nonce that is still good. The
// nonce already stops a replay in the normal course, so this line is the one
// that holds when two requests with the same token and nonce run together.
func TestNativeSeenTokenIsRefusedWithAGoodNonce(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	nonce := f.nonce(t, "google")
	token := f.fake.NativeToken("google", idptest.NativeToken{User: idptest.User{Subject: "g-1", Email: "ada@acme.com", EmailVerified: true, HostedDomain: "acme.com"}, Nonce: nonce})
	if first, err := onetime.New(f.pool).Seen(context.Background(), "acme", "social_native_token", token, time.Hour); err != nil || !first {
		t.Fatalf("seen: %v, %v", first, err)
	}
	res := f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "id_token": token, "nonce": nonce})
	failedWith(t, "seen token", res, http.StatusUnauthorized, "invalid_id_token")
	if got := f.observed.all(); !slices.Contains(got, "google/token_replayed") {
		t.Errorf("observed %v", got)
	}
	// The nonce was not used up by the refused request.
	if res := f.signInNativeWith(t, native{provider: "google"}, nonce); res.status != http.StatusOK && res.status != http.StatusUnauthorized {
		t.Errorf("%d", res.status)
	}
}

func TestNativeConcurrentReplayWorksOnce(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	nonce := f.nonce(t, "google")
	token := f.fake.NativeToken("google", idptest.NativeToken{User: idptest.User{Subject: "g-1", Email: "ada@acme.com", EmailVerified: true, HostedDomain: "acme.com"}, Nonce: nonce})
	var wg sync.WaitGroup
	statuses := make([]int, 8)
	for i := range statuses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i] = f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "id_token": token, "nonce": nonce}).status
		}()
	}
	wg.Wait()
	ok := 0
	for _, s := range statuses {
		if s == http.StatusOK {
			ok++
		}
	}
	if ok != 1 {
		t.Errorf("statuses %v, want exactly one 200", statuses)
	}
	for _, s := range statuses {
		if s != http.StatusOK && s != http.StatusUnauthorized && s != http.StatusBadRequest {
			t.Errorf("statuses %v", statuses)
		}
	}
}

func TestNativeLinkingRules(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", true)
	unverified := idptest.User{Subject: "g-2", Email: "ada@acme.com", EmailVerified: false}
	failedWith(t, "unverified email", f.signInNative(t, native{provider: "google", user: unverified}), http.StatusForbidden, "email_not_verified")
	failedWith(t, "no email", f.signInNative(t, native{provider: "google", user: idptest.User{Subject: "g-3"}}), http.StatusForbidden, "email_missing")
	// A suspended user is refused without saying why.
	f.exec(t, "UPDATE users SET state = 'suspended' WHERE email = 'grace@acme.com'")
	failedWith(t, "suspended", f.signInNative(t, native{provider: "google", user: idptest.User{Subject: "g-4", Email: "grace@acme.com", EmailVerified: true, HostedDomain: "acme.com"}}), http.StatusForbidden, "access_denied")
	// Pre-registration: an account whose address was never verified is cleaned up by the link.
	f.exec(t, "UPDATE users SET email_verified = false WHERE email = 'ada@acme.com'")
	if res := f.signInNative(t, native{provider: "google", user: idptest.User{Subject: "g-5", Email: "ada@acme.com", EmailVerified: true, HostedDomain: "acme.com"}}); res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if res := f.backend(t, login("ada", "correct horse battery")); res.status != http.StatusUnauthorized {
		t.Errorf("the password of the cleaned account works: %d", res.status)
	}
	got := actions(f.events(t, "acme"))
	for _, want := range []string{"identity.link/success", "session.end/success"} {
		if !slices.Contains(got, want) {
			t.Errorf("events %v lack %s", got, want)
		}
	}
	reasons := f.observed.all()
	for _, want := range []string{"google/email_not_verified", "google/email_missing", "google/user_not_usable", "google/success"} {
		if !slices.Contains(reasons, want) {
			t.Errorf("observed %v lacks %s", reasons, want)
		}
	}
}

func TestNativeProviderMustBeOn(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{"/t/acme/sign-in/social/nonce", "/t/acme/sign-in/social"} {
		failedWith(t, "not configured "+path, f.post(t, path, "backend", map[string]any{"provider": "google", "id_token": "x", "nonce": "y"}), http.StatusConflict, "provider_disabled")
	}
	f.enable(t, "google", false)
	f.exec(t, "UPDATE identity_providers SET enabled = false")
	failedWith(t, "disabled", f.post(t, "/t/acme/sign-in/social/nonce", "backend", map[string]any{"provider": "google"}), http.StatusConflict, "provider_disabled")
	failedWith(t, "unknown provider", f.post(t, "/t/acme/sign-in/social/nonce", "backend", map[string]any{"provider": "github"}), http.StatusBadRequest, "invalid_request")
	// The provider of another tenant does not count, and the system realm has none.
	f.exec(t, "UPDATE identity_providers SET enabled = true")
	res := f.post(t, "/sign-in/social/nonce", "ops", map[string]any{"provider": "google"})
	if res.status == http.StatusOK {
		t.Fatalf("the system realm issued a nonce: %s", res.raw)
	}
}

func TestNativeClientAuthentication(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	for _, path := range []string{"/t/acme/sign-in/social", "/t/acme/sign-in/social/nonce"} {
		body := `{"provider":"google","id_token":"x","nonce":"y"}`
		if res := f.send(t, request{path: path, body: body}); res.status != http.StatusUnauthorized {
			t.Errorf("%s without a client: %d", path, res.status)
		}
		if res := f.send(t, request{path: path, client: "backend", secret: "wrong", body: body}); res.status != http.StatusUnauthorized {
			t.Errorf("%s with a wrong secret: %d", path, res.status)
		}
		// A client that may not sign users in, a public client and a disabled one.
		for _, client := range []string{"worker", "spa", "off"} {
			if res := f.send(t, request{path: path, client: client, secret: f.secrets[client], body: body}); res.status != http.StatusUnauthorized && res.status != http.StatusForbidden {
				t.Errorf("%s as %s: %d", path, client, res.status)
			}
		}
		if res := f.send(t, request{path: path, client: "backend", secret: f.secrets["backend"], body: body, contentType: "text/plain"}); res.status != http.StatusBadRequest {
			t.Errorf("%s as text: %d", path, res.status)
		}
		if res := f.send(t, request{path: path, client: "backend", secret: f.secrets["backend"], body: body, method: http.MethodGet}); res.status == http.StatusOK {
			t.Errorf("%s by GET: %d", path, res.status)
		}
	}
	// No nonce for a client of a tenant that is not its own.
	if res := f.post(t, "/t/globex/sign-in/social/nonce", "backend", map[string]any{"provider": "google"}); res.status != http.StatusUnauthorized {
		t.Errorf("another tenant: %d", res.status)
	}
	// The body and the headers.
	res := f.post(t, "/t/acme/sign-in/social/nonce", "backend", map[string]any{"provider": "google"})
	if res.header.Get("Cache-Control") != "no-store" || res.header.Get("Pragma") != "no-cache" {
		t.Errorf("headers %v", res.header)
	}
	failedWith(t, "no token", f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "nonce": "y"}), http.StatusBadRequest, "invalid_request")
	failedWith(t, "bad ip", f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "nonce": "y", "id_token": "x", "ip": "nope"}), http.StatusBadRequest, "invalid_request")
	failedWith(t, "audience", f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "nonce": "y", "id_token": "x", "audience": "other-api"}), http.StatusBadRequest, "invalid_request")
}

func TestNativeSignInAsksForTheSecondFactor(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	secret, _ := f.withFactor(t)
	res := f.signInNative(t, native{provider: "google"})
	challenge, _ := res.body["challenge"].(string)
	if res.status != http.StatusOK || res.body["status"] != "mfa_required" || challenge == "" || res.body["access_token"] != nil {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	// A wrong code leaves the challenge, the right one ends with a federated session.
	failedWith(t, "wrong code", f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "code": wrongCode(t, secret)}), http.StatusUnauthorized, "invalid_code")
	done := f.post(t, "/t/acme/sign-in/mfa", "backend", map[string]any{"challenge": challenge, "code": f.code(t, secret)})
	if done.status != http.StatusOK || done.body["access_token"] == nil {
		t.Fatalf("%d %s", done.status, done.raw)
	}
	claims := claimsFor(t, done)
	if claims["idp"] != "google" || fmt.Sprint(claims["amr"]) != "[fed otp mfa]" {
		t.Errorf("claims %v", claims)
	}
	if rc := claimsFor(t, f.refresh(t, "backend", done.body["refresh_token"].(string))); rc["idp"] != "google" || fmt.Sprint(rc["amr"]) != "[fed otp mfa]" {
		t.Errorf("refreshed claims %v", rc)
	}
	last := f.events(t, "acme")
	if e := last[len(last)-1]; e.Action != "user.sign_in" || e.Details["idp"] != "google" || e.Details["via"] != "social" {
		t.Errorf("last event %+v", e)
	}
	if got := f.observed.all(); !slices.Contains(got, "google/mfa_required") {
		t.Errorf("observed %v", got)
	}
}

func TestNativeSignInUnderTheRequiredPolicyEnrols(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	f.policy(t, "acme", "required")
	res := f.signInNative(t, native{provider: "google"})
	if res.status != http.StatusOK || res.body["status"] != "mfa_enrollment_required" || res.body["challenge"] == nil || res.body["access_token"] != nil {
		t.Fatalf("%d %s", res.status, res.raw)
	}
}

func TestNativeRateLimit(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	// The limit of one address of an end user, which the backend names.
	var last response
	for range 80 {
		last = f.post(t, "/t/acme/sign-in/social", "backend", map[string]any{"provider": "google", "id_token": "x", "nonce": "y", "ip": "198.51.100.7"})
		if last.status == http.StatusTooManyRequests {
			break
		}
	}
	if last.status != http.StatusTooManyRequests || last.header.Get("Retry-After") == "" || last.body["error"] != "too_many_attempts" {
		t.Fatalf("%d %s", last.status, last.raw)
	}
	// Another end user is not held by it.
	if res := f.post(t, "/t/acme/sign-in/social/nonce", "backend", map[string]any{"provider": "google", "ip": "198.51.100.8"}); res.status != http.StatusOK {
		t.Errorf("another address: %d %s", res.status, res.raw)
	}
	if !slices.Contains(f.observed.all(), "google/rate_limited") {
		t.Errorf("observed %v", f.observed.all())
	}
}

func TestNativeFailuresAreAuditedWithoutThePerson(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", false)
	f.fake.Set(idptest.Expired)
	f.signInNative(t, native{provider: "google"})
	events := f.events(t, "acme")
	if len(events) != 1 {
		t.Fatalf("events %v", actions(events))
	}
	e := events[0]
	if e.Action != "user.sign_in" || e.Outcome != audit.Failure || e.Actor.Type != audit.Anonymous || e.Target.ID != "backend" ||
		e.Details["reason"] != "token_invalid" || e.Details["idp"] != "google" || e.Details["via"] != "social" {
		t.Errorf("event %+v", e)
	}
}

func (f fixture) setPolicy(t *testing.T, provider string, roles, domains []string) {
	t.Helper()
	_, err := f.pool.Exec(context.Background(), `UPDATE identity_providers SET default_roles = $2, allowed_domains = $3 WHERE tenant_id = 'acme' AND provider = $1`, provider, append([]string{}, roles...), append([]string{}, domains...))
	if err != nil {
		t.Fatal(err)
	}
}

func (f fixture) rolesOf(t *testing.T, email string) []string {
	t.Helper()
	var roles []string
	err := f.pool.QueryRow(context.Background(), `SELECT coalesce(array_agg(r.role_id ORDER BY r.role_id), '{}') FROM user_roles r JOIN users u ON u.id = r.user_id AND u.tenant_id = r.tenant_id WHERE u.tenant_id = 'acme' AND u.email = $1`, email).Scan(&roles)
	if err != nil {
		t.Fatal(err)
	}
	return roles
}

func TestNativeDefaultRolesOnlyForANewUser(t *testing.T) {
	f := newFixture(t)
	if err := directory.CreateRole(context.Background(), f.pool, "acme", directory.Role{ID: "member", Name: "Member"}); err != nil {
		t.Fatal(err)
	}
	f.enable(t, "google", true)
	f.setPolicy(t, "google", []string{"member"}, nil)
	stranger := idptest.User{Subject: "new-1", Email: "new@acme.com", EmailVerified: true, HostedDomain: "acme.com", Name: "New Person"}
	if res := f.signInNative(t, native{provider: "google", user: stranger}); res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.raw)
	}
	if got := f.rolesOf(t, "new@acme.com"); !slices.Equal(got, []string{"member"}) {
		t.Errorf("roles of the new user = %v", got)
	}
	// Ada exists: not the default role, at the first sign-in and at the next.
	for range 2 {
		if res := f.signInNative(t, native{provider: "google"}); res.status != http.StatusOK {
			t.Fatalf("%d %s", res.status, res.raw)
		}
	}
	if got := f.rolesOf(t, "ada@acme.com"); slices.Contains(got, "member") {
		t.Errorf("roles of an existing user = %v", got)
	}
}

func TestNativeAllowedDomains(t *testing.T) {
	f := newFixture(t)
	f.enable(t, "google", true)
	f.setPolicy(t, "google", nil, []string{"acme.com"})
	ada := idptest.User{Subject: "g-ada", Email: "ada@acme.com", EmailVerified: true, HostedDomain: "acme.com"}
	if res := f.signInNative(t, native{provider: "google", user: ada}); res.status != http.StatusOK {
		t.Fatalf("workspace account: %d %s", res.status, res.raw)
	}
	ada.HostedDomain = ""
	failedWith(t, "consumer account without hd", f.signInNative(t, native{provider: "google", user: ada}), http.StatusForbidden, "domain_not_allowed")
	ada.HostedDomain = "mail.acme.com"
	failedWith(t, "hd of a subdomain", f.signInNative(t, native{provider: "google", user: ada}), http.StatusForbidden, "domain_not_allowed")
	// A new person of another domain is refused too, and no user is made.
	stranger := idptest.User{Subject: "s-1", Email: "s@other.example", EmailVerified: true, HostedDomain: "other.example"}
	failedWith(t, "other domain", f.signInNative(t, native{provider: "google", user: stranger}), http.StatusForbidden, "domain_not_allowed")
	if _, err := directory.UserByEmail(context.Background(), f.pool, "acme", "s@other.example"); err == nil {
		t.Error("a refused sign-in created a user")
	}
	// The same list for Apple: the address alone, and not the relay of Apple.
	f.enable(t, "apple", true)
	f.setPolicy(t, "apple", nil, []string{"acme.com"})
	relay := idptest.User{Subject: "a-1", Email: "abc@privaterelay.appleid.com", EmailVerified: true, PrivateEmail: true}
	failedWith(t, "apple relay", f.signInNative(t, native{provider: "apple", user: relay}), http.StatusForbidden, "domain_not_allowed")
	if res := f.signInNative(t, native{provider: "apple", user: idptest.User{Subject: "a-2", Email: "ada@acme.com", EmailVerified: true, HostedDomain: "acme.com"}}); res.status != http.StatusOK {
		t.Fatalf("apple: %d %s", res.status, res.raw)
	}
}
