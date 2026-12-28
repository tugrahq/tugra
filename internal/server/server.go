// Package server holds the HTTP server and its routes.
package server

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/panel"
	"github.com/tugrahq/tugra/internal/panelauth"
	"github.com/tugrahq/tugra/internal/secheaders"
)

const (
	shutdownTimeout = 15 * time.Second
	readyTimeout    = 2 * time.Second
	// requestTimeout is how long the work of one request may take, the wait for
	// the database included. A database that stops answering without closing the
	// connection (a firewall that drops packets) would otherwise hold the
	// request, its connection and its goroutine for ever, and with the pool
	// exhausted every other request. It is shorter than the write timeout of the
	// server, so that the error can still be sent.
	requestTimeout = 25 * time.Second
)

// Options are what the routes need.
type Options struct {
	// Ready reports whether the service can do its work.
	Ready func(context.Context) error
	// PublicURL is the start of every token issuer.
	PublicURL  string
	PublicKeys PublicKeys
	// These answer requests below an issuer.
	Token, SignIn, SignOut, ChangePassword IssuerHandler
	// The second factor of the direct API. All of them may be nil, and then
	// the path is not served.
	SignInMFA, SignInMFAEnroll, SignInMFAConfirm IssuerHandler
	MFAEnroll, MFAConfirm, MFARemove             IssuerHandler
	SignInMFAEnrolCode, MFAEnrolCode             IssuerHandler
	// SignInSocial and SignInSocialNonce are the native sign-in with the ID token
	// of Google or Apple. Both may be nil, and then the path is not served.
	SignInSocial, SignInSocialNonce IssuerHandler
	// SignInPasskeyOptions, SignInPasskey and SignInMFAPasskey are the sign-in with a
	// passkey and the passkey as a second factor. They may be nil.
	SignInPasskeyOptions, SignInPasskey, SignInMFAPasskey IssuerHandler
	// MFARecoveryCodes makes new recovery codes for a user who is signed in.
	MFARecoveryCodes IssuerHandler
	// Revoke is the revocation endpoint of every issuer. It may be nil, and then
	// discovery does not name the endpoint. TokenPreflight answers its preflight
	// requests too.
	Revoke IssuerHandler
	// TokenPreflight answers the preflight requests of browsers for the token
	// endpoint of tenants. It may be nil.
	TokenPreflight IssuerHandler
	// HasPublicClients tells whether a tenant has a client that signs in without
	// a secret, so that discovery names the method "none". It may be nil.
	HasPublicClients func(ctx context.Context, tenant string) (bool, error)
	// LoginPage and LoginSubmit are the built-in sign-in page of tenants. Both
	// are needed, or neither is served.
	LoginPage, LoginSubmit IssuerHandler
	// SocialStart, SocialCallback and SocialContinue are the sign-in with Google
	// and Apple. All three are needed, or none is served. The callback takes GET
	// and POST: the handler checks which one the provider uses.
	SocialStart, SocialCallback, SocialContinue IssuerHandler
	// SocialNotify takes the server-to-server notifications of Apple below the
	// issuer of every tenant. Nil turns the route off.
	SocialNotify IssuerHandler
	// SAMLACS is the assertion consumer service of SAML providers: the POST of
	// a response, below login.SAMLPath. It is served when the social flow is.
	SAMLACS IssuerHandler
	// SAMLMetadata serves the metadata of Tugra for a SAML provider, below
	// login.SAMLMetadataPath. Nil turns the route off.
	SAMLMetadata IssuerHandler
	// SAMLIdPMetadata serves the metadata of Tugra as the identity provider of
	// one application, below samlidp.Path. Nil turns the route off.
	SAMLIdPMetadata IssuerHandler
	// SAMLSSO is the single sign-on service of Tugra as a SAML identity provider,
	// below samlidp.Path. Nil turns the route off.
	SAMLSSO IssuerHandler
	// LoginMFAPage and LoginMFASubmit are the second step of that sign-in, and
	// AccountMFAPage and AccountMFASubmit the page where a user who is signed in
	// manages the second factor. Each pair is needed, or neither is served.
	LoginMFAPage, LoginMFASubmit, AccountMFAPage, AccountMFASubmit IssuerHandler
	// AccountPage and AccountSubmit are the account page of a user who is signed
	// in: password, sessions and a link to the second factor.
	AccountPage, AccountSubmit IssuerHandler
	// AccountPhonePage and AccountPhoneSubmit are the page where a user who is
	// signed in adds a phone number and verifies it.
	AccountPhonePage, AccountPhoneSubmit IssuerHandler
	// Authorize is the authorization endpoint of tenants. It may be nil.
	Authorize IssuerHandler
	// Consent and ConsentSubmit are the consent page of the clients that require
	// consent. Both or neither.
	Consent, ConsentSubmit IssuerHandler
	// LoginChallenge, AcceptLogin and RejectLogin are the API for the custom
	// login page of a client, and CompleteLogin is where the browser comes back.
	// All four are needed, or none is served.
	LoginChallenge, AcceptLogin, RejectLogin, CompleteLogin IssuerHandler
	// UserInfo and UserInfoPreflight are the UserInfo endpoint of tenants. UserInfo
	// may be nil, and then discovery does not name the endpoint.
	UserInfo, UserInfoPreflight IssuerHandler
	// Logout is the end session endpoint of tenants. It may be nil, and then
	// discovery does not name the endpoint.
	Logout IssuerHandler
	// VerifyEmailPage and VerifyEmailSubmit are the page that the link of a
	// verification email opens. Both are needed, or neither is served.
	VerifyEmailPage, VerifyEmailSubmit IssuerHandler
	// ForgotPasswordPage and ForgotPasswordSubmit are the page that asks for a
	// reset link, and ResetPasswordPage and ResetPasswordSubmit the one that the
	// link opens. All four are needed, or none is served.
	ForgotPasswordPage, ForgotPasswordSubmit, ResetPasswordPage, ResetPasswordSubmit IssuerHandler
	// PasswordReset is the direct API that asks for a reset link of a user of a
	// tenant. It may be nil.
	PasswordReset IssuerHandler
	// AcceptInvitation is the direct API that sets the password of an invited
	// user. InvitationPage and InvitationSubmit are GET and POST of the page of
	// the link of an invitation.
	AcceptInvitation, InvitationPage, InvitationSubmit IssuerHandler
	// Branding is what the built-in pages of a tenant show. It may be nil.
	Branding func(ctx context.Context, tenant string) (page.Brand, error)
	// AllowOrigin tells whether a page at origin may read the public documents
	// of a tenant, which are the discovery document and the keys. It may be nil:
	// then browsers may not.
	AllowOrigin func(ctx context.Context, tenant, origin string) (bool, error)
	// AdvertiseCodeFlow adds the authorization code flow to the discovery
	// documents of tenants. Set it only when the token endpoint can finish the
	// flow. Authorize has to be set as well.
	AdvertiseCodeFlow bool
	// BackchannelLogout adds backchannel_logout_supported and
	// backchannel_logout_session_supported to the discovery document of the
	// tenants. Set it only while the process sends logout tokens.
	BackchannelLogout bool
	// API serves the management API below /api/v1/. It may be nil.
	API http.Handler
	// SCIM serves SCIM 2.0 below /t/{tenant}/scim/v2/. It may be nil.
	SCIM http.Handler
	// Metrics serves /metrics. It may be nil.
	Metrics http.Handler
	// Panel serves the admin panel below /admin/. It may be nil, and then the
	// path is not served.
	Panel http.Handler
	// PanelAPI serves the sign-in and the session of the panel below
	// /api/v1/panel/. It may be nil, and then the path is not served.
	PanelAPI http.Handler
	// MaxInFlight is the most requests that run at the same moment; the others
	// wait in the order of their arrival, up to their deadline. The probes and
	// /metrics never wait. 0 means no limit. Set it to a small multiple of the
	// connections of the database pool.
	MaxInFlight int
}

// Handler returns the routes of the service. Every request has a deadline of
// requestTimeout.
func Handler(o Options, logger *slog.Logger) http.Handler {
	routes := routes(o, logger)
	limited := routes
	if o.MaxInFlight > 0 {
		limited = limitInFlight(routes, o.MaxInFlight)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		r = r.WithContext(ctx)
		switch r.URL.Path {
		case "/healthz", "/readyz", "/metrics":
			routes.ServeHTTP(w, r)
		default:
			limited.ServeHTTP(w, r)
		}
	})
}

// limitInFlight lets n requests run at the same moment and makes the others
// wait in the order of their arrival (the waiters of a channel are served in
// order). A request that waits until its deadline gets 503 "busy" with
// Retry-After and never reaches next.
//
// Without it, a flood of requests that each need many round trips to the
// database share the few connections of the pool evenly: every request moves
// forward a little, and when the work of all of them takes longer than the
// request deadline, all of them end at the deadline and none is answered. With
// it the first requests finish in full time and only the ones at the back wait
// for their turn or give up.
func limitInFlight(next http.Handler, n int) http.Handler {
	slots := make(chan struct{}, n)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			next.ServeHTTP(w, r)
		case <-r.Context().Done():
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Retry-After", "1")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"busy"}`)
		}
	})
}

func routes(o Options, logger *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeStatus(w, http.StatusOK, "ok")
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
		defer cancel()
		if err := o.Ready(ctx); err != nil {
			logger.Warn("not ready", "error", err.Error())
			writeStatus(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		writeStatus(w, http.StatusOK, "ok")
	})
	if o.Metrics != nil {
		mux.Handle("GET /metrics", o.Metrics)
	}
	issuers(mux, o, logger)
	if o.API != nil {
		mux.Handle("/api/v1/", o.API)
	}
	if o.SCIM != nil {
		mux.Handle("/t/{tenant}/scim/v2/", o.SCIM)
	}
	if o.Panel != nil {
		mux.Handle(panel.Path, o.Panel)
	}
	if o.PanelAPI != nil {
		mux.Handle(panelauth.Prefix, o.PanelAPI)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The type of an answer is what it says: a browser must not guess that
		// a JSON document of an issuer is something else.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// No browser feature, and no load by another origin without CORS. The
		// answers that applications read say otherwise themselves.
		secheaders.Default(w.Header())
		mux.ServeHTTP(w, r)
	})
}

func writeStatus(w http.ResponseWriter, code int, status string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, `{"status":"`+status+`"}`)
}

// Serve serves handler on l until ctx is cancelled, then lets running requests finish.
func Serve(ctx context.Context, l net.Listener, handler http.Handler, logger *slog.Logger) error {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()

	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}

	logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}
