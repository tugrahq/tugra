// Command tugra runs the identity and access management service.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/backchannel"
	"github.com/tugrahq/tugra/internal/clientip"
	"github.com/tugrahq/tugra/internal/config"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/emailverify"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/idp"
	"github.com/tugrahq/tugra/internal/idpstore"
	"github.com/tugrahq/tugra/internal/invitation"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/ldapauth"
	"github.com/tugrahq/tugra/internal/login"
	"github.com/tugrahq/tugra/internal/logsafe"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/maintenance"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/memlimit"
	"github.com/tugrahq/tugra/internal/metrics"
	"github.com/tugrahq/tugra/internal/notice"
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/onetime"
	"github.com/tugrahq/tugra/internal/page"
	"github.com/tugrahq/tugra/internal/panel"
	"github.com/tugrahq/tugra/internal/panelauth"
	"github.com/tugrahq/tugra/internal/panelsession"
	"github.com/tugrahq/tugra/internal/passkey"
	"github.com/tugrahq/tugra/internal/passwordreset"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/phone"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/saml"
	"github.com/tugrahq/tugra/internal/samlidp"
	"github.com/tugrahq/tugra/internal/scim"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/sms"
	"github.com/tugrahq/tugra/internal/social"
	"github.com/tugrahq/tugra/internal/sso"
	"github.com/tugrahq/tugra/internal/suspicious"
	"github.com/tugrahq/tugra/internal/token"
	"github.com/tugrahq/tugra/internal/totp"
	"github.com/tugrahq/tugra/internal/version"
)

func main() {
	os.Exit(execute(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// execute runs the program and returns its exit code.
func execute(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "mfa" {
		return executeMFA(args[1:], getenv, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "version" {
		return executeVersion(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "config" {
		return executeConfig(args[1:], stdout, stderr)
	}
	done, err := handleArgs(args, stdout)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "tugra:", err)
		return 2
	}
	if done {
		return 0
	}
	logger := slog.New(slog.NewJSONHandler(stdout, nil))
	slog.SetDefault(logger) // libraries log through the default logger
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, getenv, logger); err != nil {
		logger.Error("tugra stopped", "error", err.Error())
		return 1
	}
	return 0
}

// handleArgs answers the command line of the server. Tugra is configured through
// the environment, so --version is the only argument besides the commands that
// execute takes first. It reports whether the program has finished its work.
func handleArgs(args []string, stdout io.Writer) (bool, error) {
	for _, arg := range args {
		switch arg {
		case "--version", "-version":
			_, err := fmt.Fprintf(stdout, "tugra %s\n", version.String())
			return true, err
		default:
			return false, fmt.Errorf("unknown argument %q: the settings come from the environment, see docs/architecture.md", arg)
		}
	}
	return false, nil
}

func run(ctx context.Context, getenv func(string) string, logger *slog.Logger) error {
	logger.Info("starting", "version", version.String())
	if limit := memlimit.Set(getenv, "/sys/fs/cgroup"); limit > 0 {
		logger.Info("memory limit of the Go runtime set from the container", "bytes", limit)
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	logger.Info("trusted proxies", "count", len(cfg.TrustedProxies))
	logger.Info("outbound requests to administrator URLs are limited to public addresses", "allowed_entries", cfg.OutboundAllowedHosts)
	if cfg.Outbound.LoopbackHTTP() {
		logger.Warn("TUGRA_OUTBOUND_ALLOW_LOOPBACK_HTTP is on: requests to loopback addresses over plain http are allowed, for tests and local development only")
	}
	if cfg.AuditRetention > 0 {
		logger.Info("audit events are deleted after the retention", "days", int(cfg.AuditRetention.Hours()/24))
	} else {
		logger.Info("audit events are kept without limit", "hint", "set TUGRA_AUDIT_RETENTION_DAYS to bound the size of the audit table")
	}
	// Before anything else, so that a wrong file stops a new version while the
	// old one keeps running.
	var file *declarative.File
	if cfg.ConfigPath != "" {
		f, err := declarative.Load(cfg.ConfigPath, declarative.Env{})
		if err != nil {
			return fmt.Errorf("%s: %w", cfg.ConfigPath, err)
		}
		file = &f
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL, logger)
	if err != nil {
		return err
	}
	defer pool.Close()
	// The readiness check has a connection of its own: a busy pool of requests
	// must not make /readyz unready while the database answers.
	probe := db.OpenProbe(ctx, pool)
	defer probe.Close()
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	recorder := audit.NewRecorder(pool, logger)
	meter := metrics.New(pool)
	recorder.Observe = meter.Event
	box, err := encrypt.New(cfg.EncryptionKey, cfg.DecryptKeys...)
	if err != nil {
		return err
	}
	smtp := mail.NewStore(pool, box)
	signingKeys := keys.NewStore(pool, box)
	emails := mail.NewQueue(mail.QueueOptions{
		Pool: pool, Store: smtp, Box: box, PublicURL: cfg.PublicURL, Logger: logger, Observe: meter.Email,
	})
	notices := notice.New(notice.Options{Pool: pool, Queue: emails, Logger: logger})
	recorder.Notify = notices.Observe
	limiter := ratelimit.New(pool, box.Derive("ratelimit"))
	recorder.Limiter = limiter
	factors := totp.NewStore(pool, box, limiter, logger).WithRecoveryAudit(recorder)
	// A change of the host of the public URL breaks every passkey: refuse it
	// here, before anything is served, while passkeys exist.
	passkeys, err := passkey.NewStore(pool, cfg.PublicURL)
	switch {
	case errors.Is(err, passkey.ErrNoDomain):
		// A browser gives no passkey to an address: the installation has none.
		logger.Info("passkeys are off: the host of TUGRA_PUBLIC_URL is an IP address")
		passkeys = nil
		if err := passkey.CheckRelyingParty(ctx, pool, ""); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		if err := passkeys.CheckRelyingParty(ctx); err != nil {
			return err
		}
	}
	// The second proof for the first second factor under the required policy.
	enrolStore := enrolcode.NewStore(pool, box.Derive("enrolment-code"))
	enrolment := &enrolcode.Service{Store: enrolStore, SMTP: smtp, Queue: emails, Limiter: limiter}
	// Every stored secret is in this list, so that a key rotation moves it.
	idps := idpstore.NewStore(pool, box).WithOutbound(cfg.Outbound).WithSAML(saml.NewFetcher(cfg.Outbound, meter.EgressRequest, nil))
	// The text messages of the phone verification go to a webhook of the
	// installation, through the one client for URLs that administrators supply.
	smsOptions := egress.Options{Purpose: sms.Purpose, Policy: cfg.Outbound, Observe: meter.EgressRequest}
	smsStore := sms.NewStore(pool, box, smsOptions)
	smsSender := sms.NewSender(egress.NewClient(smsOptions))
	smsQueue := sms.NewQueue(sms.QueueOptions{
		Pool: pool, Store: smsStore, Box: box, Sender: smsSender, Logger: logger, Observe: meter.SMS,
	})
	phones := phone.New(phone.Options{
		Pool: pool, SMS: smsStore, Queue: smsQueue, Limiter: limiter, Key: box.Derive("phone-code"), Logger: logger,
	})
	ldapClient := ldapauth.NewClient(ldapauth.Options{Policy: cfg.Outbound, AllowPlain: cfg.LDAPAllowPlain, Observe: meter.EgressRequest})
	ldapStore := ldapauth.NewStore(pool, box, ldapClient.CheckReachable)
	// Tugra as a SAML identity provider: the signing keys of the tenants and the
	// registration of the applications.
	samlKeys := samlidp.NewKeys(pool, box)
	samlService := &samlidp.Service{Pool: pool, Keys: samlKeys, Fetcher: saml.NewFetcher(cfg.Outbound, meter.EgressRequest, nil)}
	secrets := []secretStore{signingKeys, smtp, emails, factors, idps, ldapStore, smsStore, smsQueue, samlKeys}
	// Before anything is written: a key that does not fit the database must not
	// show up later, at the first sign-in that needs a stored secret.
	if err := checkEncryptionKeys(ctx, secrets...); err != nil {
		return err
	}
	admin := directory.Admin{Email: cfg.AdminEmail, Username: cfg.AdminUsername, Password: cfg.AdminPassword}
	if err := directory.EnsureInitialAdmin(ctx, pool, admin, logger); err != nil {
		return err
	}
	if file != nil {
		if _, err := declarative.Apply(ctx, pool, *file, smtp, idps, recorder, logger, declarative.WithOutbound(cfg.Outbound)); err != nil {
			return fmt.Errorf("%s: %w", cfg.ConfigPath, err)
		}
	}
	if err := samlidp.WarnWeakCertificates(ctx, pool, logger); err != nil {
		logger.Error("cannot check the stored SAML certificates", "error", err.Error())
	}
	meter.ReportPendingReencryption(pendingSecrets(secrets...))
	meter.ReportSAMLSigningCertExpiry(samlKeys.SecondsToExpiry)
	issuer := token.NewIssuer(signingKeys)
	// Tells the applications of a client when its sessions end. The address is an
	// administrator's, so the requests go through the guard of internal/egress.
	logouts := backchannel.New(backchannel.Options{
		Pool: pool, Issuer: issuer, PublicURL: cfg.PublicURL, Audit: recorder, Logger: logger, Observe: meter.Backchannel,
		Client: egress.NewClient(egress.Options{Purpose: "logout", Policy: cfg.Outbound, Observe: meter.EgressRequest}),
	})
	meter.ReportBackchannelQueue(logouts.Depth)
	// The one place that notices a sign-in from a context that the user has not
	// used before: every kind of session tells it when a sign-in has succeeded.
	watch := suspicious.New(suspicious.Options{Pool: pool, Audit: recorder, Notice: notices, Logger: logger, Observe: meter.UnusualSignIn})
	sessions := session.NewService(pool, box, issuer)
	sessions.WatchSignIns(watch)
	providers := idp.Default(idp.NewClient(), idp.WithObserver(meter.IDPRequest))
	// The generic OpenID Connect providers: every request to an issuer that an
	// administrator named goes through the guard of internal/egress.
	oidcProviders := idp.NewOIDC(idp.OIDCOptions{Policy: cfg.Outbound, Egress: meter.EgressRequest, Observer: meter.IDPRequest})
	direct := signin.NewEndpoint(pool, sessions, limiter, factors, recorder, logger).WithEnrolment(enrolment).
		WithSocial(signin.SocialOptions{Providers: providers, Store: idps, Observe: meter.SocialNativeSignIn}).
		WithLDAP(signin.LDAPOptions{Store: ldapStore, Client: ldapClient, Audit: recorder}).WithPasskeys(passkeys)
	ssoSessions, err := sso.NewService(pool, cfg.PublicURL)
	if err != nil {
		return err
	}
	ssoSessions.WatchSignIns(watch)
	panelSessions, err := panelsession.NewService(panelsession.Options{
		Watch: watch, Pool: pool, PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("panel-csrf"), Audit: recorder, Logger: logger,
	})
	if err != nil {
		return err
	}
	logins := login.NewStore(pool)
	resolver := clientip.New(cfg.TrustedProxies)
	direct.ClientIP = resolver
	codes := oauth.NewCodes(pool)
	oneTime := onetime.New(pool)
	secondFactor := login.NewSecondFactor(login.SecondOptions{
		Pool: pool, Factors: factors, Steps: oneTime, Enrol: enrolment, SSO: ssoSessions, Audit: recorder,
		Passkeys: passkeys, Limiter: limiter, ClientIP: resolver,
		PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: logger,
	})
	authorize := oauth.NewAuthorizeEndpoint(oauth.AuthorizeOptions{
		Pool: pool, SSO: ssoSessions, Logins: logins, Codes: codes, Audit: recorder, Limiter: limiter, Watch: watch,
		ClientIP: resolver, Keys: signingKeys.Public, Challenges: oneTime, Second: secondFactor, Logger: logger,
		Providers: idps.Enabled, PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("consent-csrf"),
	})
	// The sign-in page and the sign-in with a provider go on with the request
	// that was stored: an authorization request, or one of an application that
	// signs in with SAML. The data of the request says which.
	samlEndpoint := &samlidp.Endpoint{
		Service: samlService, Limiter: limiter, ClientIP: resolver, Logger: logger, PublicURL: cfg.PublicURL,
		Logins: logins, Sessions: ssoSessions, Second: secondFactor, Watch: watch, Audit: recorder,
	}
	continueSignIn := func(w http.ResponseWriter, r *http.Request, c login.Completed) {
		if samlidp.IsRequest(c.Request.Data) {
			samlEndpoint.Continue(w, r, c)
			return
		}
		authorize.Continue(w, r, c)
	}
	denySignIn := func(w http.ResponseWriter, r *http.Request, tenant string, stored login.Request, code, description string) {
		if samlidp.IsRequest(stored.Data) {
			samlEndpoint.Deny(w, r, tenant, stored, code, description)
			return
		}
		authorize.Deny(w, r, tenant, stored, code, description)
	}
	resets, err := passwordreset.New(passwordreset.Options{
		Pool: pool, SMTP: smtp, Queue: emails, Limiter: limiter, Audit: recorder, ClientIP: resolver,
		PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("reset-password-csrf"), Logger: logger,
	})
	if err != nil {
		return err
	}
	// Requests that were answered already still queue their message.
	defer resets.Wait()
	authenticator := signin.NewAuthenticator(pool, limiter, logger).WithLDAP(signin.LDAPOptions{Store: ldapStore, Client: ldapClient, Audit: recorder})
	pages := login.NewPages(login.Options{
		Pool: pool, Store: logins, Authenticator: authenticator, SSO: ssoSessions, Audit: recorder,
		ClientIP: resolver, PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("login-csrf"), Logger: logger,
		Second: secondFactor, Continue: continueSignIn, ResetAvailable: resets.Available, Passkeys: passkeys, Limiter: limiter,
		Providers: func(ctx context.Context, tenant string) []login.Button {
			buttons, err := idps.Buttons(ctx, tenant)
			if err != nil {
				// A page without the buttons is better than none.
				logger.Error("cannot read the identity providers", "tenant", logsafe.Clean(tenant), "error", err.Error())
			}
			out := make([]login.Button, len(buttons))
			for i, b := range buttons {
				out[i] = login.Button{Key: b.Key, Label: b.Label}
			}
			return out
		},
	})
	socialSignIn := social.New(social.Options{
		Pool: pool, Providers: providers, OIDC: oidcProviders, Store: idps,
		Logins: logins, Tokens: oneTime, SSO: ssoSessions, Second: secondFactor, Box: box, Audit: recorder,
		Limiter: limiter, ClientIP: resolver, Continue: continueSignIn, Deny: denySignIn,
		Observe: meter.SocialSignIn, ObserveNotification: meter.SocialNotification, Logger: logger,
	})
	account := login.NewAccount(login.AccountOptions{
		Pool: pool, Factors: factors, Authenticator: authenticator, SSO: ssoSessions, Audit: recorder, ClientIP: resolver, Limiter: limiter, Enrol: enrolment,
		Links: socialSignIn, Passkeys: passkeys, PhoneOffered: phones.Offered, PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("account-csrf"), Logger: logger,
	})
	phonePage := phone.NewPage(phone.PageOptions{
		Pool: pool, Service: phones, SSO: ssoSessions, Audit: recorder, ClientIP: resolver,
		PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("phone-csrf"), Logger: logger,
	})
	verification, err := emailverify.New(emailverify.Options{
		Pool: pool, SMTP: smtp, Queue: emails, Limiter: limiter, Audit: recorder,
		PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("verify-email-csrf"), Logger: logger,
	})
	if err != nil {
		return err
	}
	invitations, err := invitation.New(invitation.Options{
		Pool: pool, SMTP: smtp, Queue: emails, Limiter: limiter, Audit: recorder,
		PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("invitation-csrf"), Logger: logger,
		// A tenant that requires a second factor sets up the first one at once:
		// accepting the invitation proved control of the email address.
		Then: func(w http.ResponseWriter, r *http.Request, tenant, issuerURL string, user pgtype.UUID) bool {
			step, err := secondFactor.Needs(r.Context(), tenant, user)
			if err != nil || step != login.StepEnroll {
				return false
			}
			account, err := directory.GetUser(r.Context(), pool, tenant, user)
			if err != nil {
				return false
			}
			secondFactor.BeginEnrolment(w, r, tenant, issuerURL, account)
			return true
		},
	})
	if err != nil {
		return err
	}
	maintenanceCtx, stopMaintenance := context.WithCancel(ctx)
	maintained := make(chan struct{})
	var background sync.WaitGroup
	background.Go(func() { emails.Run(maintenanceCtx) })
	background.Go(func() { logouts.Run(maintenanceCtx) })
	background.Go(func() { smsQueue.Run(maintenanceCtx) })
	go func() {
		defer close(maintained)
		maintenance.Run(maintenanceCtx, logger, time.Minute,
			maintenance.Task{Name: "refresh tokens", Run: func(ctx context.Context) error { return session.Purge(ctx, pool) }},
			maintenance.Task{Name: "single sign-on sessions", Run: func(ctx context.Context) error { return sso.Purge(ctx, pool) }},
			maintenance.Task{Name: "admin panel sessions", Run: panelSessions.Purge},
			maintenance.Task{Name: "sign-in requests", Run: func(ctx context.Context) error { return login.Purge(ctx, pool) }},
			maintenance.Task{Name: "authorization codes", Run: func(ctx context.Context) error { return oauth.PurgeCodes(ctx, pool) }},
			maintenance.Task{Name: "one-time tokens", Run: func(ctx context.Context) error { return onetime.Purge(ctx, pool) }},
			maintenance.Task{Name: "SAML assertions", Run: idps.PurgeAssertions},
			maintenance.Task{Name: "email queue", Run: emails.Purge},
			maintenance.Task{Name: "back-channel logouts", Run: logouts.Purge},
			maintenance.Task{Name: "text message queue", Run: smsQueue.Purge},
			maintenance.Task{Name: "phone codes", Run: phones.Purge},
			maintenance.Task{Name: "second factors", Run: factors.Purge},
			maintenance.Task{Name: "sign-in contexts", Run: func(ctx context.Context) error { return suspicious.Purge(ctx, pool) }},
			maintenance.Task{Name: "passkeys of deleted users", Run: func(ctx context.Context) error { return passkey.Purge(ctx, pool) }},
			maintenance.Task{Name: "enrolment codes", Run: enrolStore.Purge},
			maintenance.Task{Name: "identities of deleted users", Run: func(ctx context.Context) error { return directory.PurgeDeletedUserIdentities(ctx, pool) }},
			maintenance.Task{Name: "rate limits", Run: func(ctx context.Context) error { return ratelimit.Purge(ctx, pool) }},
			maintenance.Task{Name: "audit events", Run: (&audit.Purger{Pool: pool, Logger: logger, Keep: cfg.AuditRetention}).Purge},
			maintenance.Task{Name: "retired signing keys", Run: signingKeys.DeleteExpired},
			maintenance.Task{Name: "SAML signing keys", Run: func(ctx context.Context) error {
				return errors.Join(samlKeys.PrepareExpiring(ctx), samlKeys.Purge(ctx))
			}},
			maintenance.Task{Name: "re-encryption", Run: reencrypt(len(cfg.DecryptKeys) > 0, logger, secrets...)},
		)
	}()
	defer func() {
		stopMaintenance()
		<-maintained
		background.Wait()
	}()
	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	logger.Info("listening", "address", l.Addr().String())
	tokens := oauth.NewTokenEndpoint(oauth.TokenOptions{
		Pool: pool, Issuer: issuer, Sessions: sessions, Codes: codes, Limiter: limiter, ClientIP: resolver, Audit: recorder, Logger: logger,
	})
	logout := oauth.NewLogoutEndpoint(oauth.LogoutOptions{
		Pool: pool, SSO: ssoSessions, Sessions: sessions, Audit: recorder, Keys: signingKeys.Public,
		PublicURL: cfg.PublicURL, CSRFKeys: box.DeriveAll("logout-csrf"), Logger: logger,
	})
	personalTokens := pat.NewService(pat.Options{Pool: pool, Limiter: limiter, Audit: recorder, ClientIP: resolver, Observe: meter.PersonalTokenUse, Logger: logger})
	userinfo := oauth.NewUserInfoEndpoint(oauth.UserInfoOptions{Pool: pool, Keys: signingKeys.Public, Logger: logger, Tokens: personalTokens})
	managers := management.NewAuthenticator(pool, signingKeys, logger)
	managers.AcceptPersonalTokens(personalTokens)
	var adminPanel, adminPanelAPI http.Handler
	if cfg.Panel {
		adminPanel = panel.Handler()
		adminPanelAPI = panelauth.New(panelauth.Options{
			Pool: pool, Sessions: panelSessions, Authenticator: authenticator, Factors: factors, Passkeys: passkeys, Challenges: oneTime, Enrol: enrolment,
			Audit: recorder, Limiter: limiter, ClientIP: resolver, Logger: logger,
		}).Handler()
		// The cookie of the panel is the one thing besides a token that the
		// management API accepts, and only while the panel is on.
		managers.AcceptPanelSessions(panelSessions)
		if !panel.Built() {
			logger.Warn("this binary holds no built admin panel; /admin/ shows a notice")
		}
	} else {
		logger.Info("the admin panel is turned off")
	}
	return server.Serve(ctx, l, meter.Middleware(suspicious.Middleware(resolver, server.Handler(server.Options{
		Ready: probe.Ping,
		// Twice the connections of the pool: a request waits for a connection
		// only a part of its time, and the ones beyond wait in line (see
		// server.MaxInFlight).
		MaxInFlight: 2 * int(pool.Config().MaxConns),
		Panel:       adminPanel,
		PanelAPI:    adminPanelAPI,
		Metrics:     meter.Handler(),
		PublicURL:   cfg.PublicURL,
		PublicKeys:  signingKeys.Public,
		SCIM: scim.New(scim.Options{
			Pool: pool, Authenticator: managers, PublicURL: cfg.PublicURL, Audit: recorder, Logger: logger, Notices: notices, Observe: meter.SCIMOperation,
			Invite: func(ctx context.Context, tenant string, user directory.User) error {
				return invitations.Resend(ctx, tenant, user)
			},
		}).Handler(),
		API: api.New(pool, managers, signingKeys,
			api.Mail{Store: smtp, Limiter: limiter, Verify: verification, Invitations: invitations, Notices: notices, EnrolCodes: enrolStore}, factors, cfg.PublicURL, recorder, logger).WithIdentityProviders(idps).WithLDAP(ldapStore, ldapClient).WithSAML(samlService).WithOutbound(cfg.Outbound).WithIdentityProbe(oidcProviders).WithPasskeys(passkeys).WithPhones(phones, smsStore, smsSender).Handler(),
		Token:          tokens.Serve,
		Revoke:         tokens.Revoke,
		TokenPreflight: tokens.Preflight,
		HasPublicClients: func(ctx context.Context, tenant string) (bool, error) {
			return directory.HasPublicCodeClients(ctx, pool, tenant)
		},
		Authorize: authorize.Serve,
		Consent:   authorize.Consent, ConsentSubmit: authorize.ConsentSubmit,
		Logout: logout.Serve,
		Branding: func(ctx context.Context, tenant string) (page.Brand, error) {
			b, err := directory.GetBranding(ctx, pool, tenant)
			return page.Brand{Title: b.PageTitle, Logo: b.Logo, DefaultLocale: b.DefaultLocale}, err
		},
		UserInfo: userinfo.Serve, UserInfoPreflight: userinfo.Preflight,
		AllowOrigin: func(ctx context.Context, tenant, origin string) (bool, error) {
			return oauth.OriginAllowedFor(ctx, pool, tenant, origin)
		},
		// The code flow works end to end: the token endpoint issues an ID token.
		AdvertiseCodeFlow: true,
		BackchannelLogout: true,
		SignIn:            direct.Serve,
		SignOut:           direct.SignOut,

		ChangePassword: direct.ChangePassword,
		SignInMFA:      direct.MFA, SignInMFAEnroll: direct.MFAEnroll, SignInMFAConfirm: direct.MFAConfirm,
		SignInSocial: direct.SocialSignIn, SignInSocialNonce: direct.SocialNonce,
		SignInPasskeyOptions: direct.PasskeyOptions, SignInPasskey: direct.PasskeySignIn, SignInMFAPasskey: direct.MFAPasskeyOptions,
		SignInMFAEnrolCode: direct.MFAEnrolCode, MFAEnrolCode: direct.SelfEnrolCode,
		MFAEnroll: direct.SelfEnroll, MFAConfirm: direct.SelfConfirm, MFARemove: direct.SelfRemove, MFARecoveryCodes: direct.SelfRecoveryCodes,
		LoginChallenge: authorize.LoginChallenge,
		AcceptLogin:    authorize.AcceptLogin,
		RejectLogin:    authorize.RejectLogin,
		CompleteLogin:  authorize.CompleteLogin,
		LoginPage:      pages.Show,
		LoginSubmit:    pages.Submit,
		SocialStart:    socialSignIn.Start, SocialCallback: socialSignIn.Callback, SocialContinue: socialSignIn.Continue, SAMLACS: socialSignIn.ACS, SAMLMetadata: socialSignIn.Metadata, SAMLIdPMetadata: samlEndpoint.Metadata, SAMLSSO: samlEndpoint.SSO,
		SocialNotify: socialSignIn.Notify,
		LoginMFAPage: secondFactor.Show, LoginMFASubmit: secondFactor.Submit,
		AccountMFAPage: account.Show, AccountMFASubmit: account.Submit,
		AccountPage: account.ShowHome, AccountSubmit: account.SubmitHome,
		AccountPhonePage: phonePage.Show, AccountPhoneSubmit: phonePage.Submit,

		VerifyEmailPage:   verification.Show,
		VerifyEmailSubmit: verification.Submit,

		AcceptInvitation: direct.AcceptInvitation(invitations.Accept),
		InvitationPage:   invitations.Show, InvitationSubmit: invitations.Submit,

		PasswordReset:      direct.PasswordReset(resets.Request),
		ForgotPasswordPage: resets.ShowRequest, ForgotPasswordSubmit: resets.SubmitRequest,
		ResetPasswordPage: resets.Show, ResetPasswordSubmit: resets.Submit,
	}, logger))), logger)
}

// secretStore holds secrets that are encrypted with the encryption key.
type secretStore interface {
	Reencrypt(context.Context) (int, error)
	Pending(context.Context) (int64, error)
	// Unreadable counts the secrets that no configured key can read.
	Unreadable(context.Context) (int64, error)
	// Name says what the secrets are, in the plural.
	Name() string
}

// checkEncryptionKeys stops the start when a stored secret was encrypted with a
// key that is not configured, for example after a restore with the wrong key.
// The message names how many secrets of which kind, and never a value.
func checkEncryptionKeys(ctx context.Context, stores ...secretStore) error {
	var lost []string
	for _, s := range stores {
		n, err := s.Unreadable(ctx)
		if err != nil {
			return fmt.Errorf("checking the encryption key: %w", err)
		}
		if n > 0 {
			lost = append(lost, fmt.Sprintf("%s: %d", s.Name(), n))
		}
	}
	if len(lost) == 0 {
		return nil
	}
	return fmt.Errorf("the database holds secrets that no configured encryption key can read (%s): "+
		"set the key that encrypted them as TUGRA_ENCRYPTION_KEY or in TUGRA_ENCRYPTION_DECRYPT_KEYS, "+
		"see docs/guides/backup-and-restore.md", strings.Join(lost, ", "))
}

// pendingSecrets counts the secrets that are not under the current key.
func pendingSecrets(stores ...secretStore) func(context.Context) (int64, error) {
	return func(ctx context.Context) (int64, error) {
		var total int64
		for _, s := range stores {
			n, err := s.Pending(ctx)
			if err != nil {
				return 0, err
			}
			total += n
		}
		return total, nil
	}
}

// reencrypt returns the maintenance task that moves the stored secrets to the
// current encryption key. It has work only while old keys are configured.
func reencrypt(rotating bool, logger *slog.Logger, stores ...secretStore) func(context.Context) error {
	return func(ctx context.Context) error {
		if !rotating {
			return nil
		}
		moved := 0
		var failed []error
		for _, s := range stores {
			n, err := s.Reencrypt(ctx)
			moved += n
			failed = append(failed, err)
		}
		if moved > 0 {
			logger.Info("re-encrypted stored secrets with the current encryption key", "count", moved)
		}
		return errors.Join(failed...)
	}
}
