// Command tugra runs the identity and access management service.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tugrahq/tugra/internal/api"
	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/config"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/declarative"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/keys"
	"github.com/tugrahq/tugra/internal/maintenance"
	"github.com/tugrahq/tugra/internal/management"
	"github.com/tugrahq/tugra/internal/metrics"
	"github.com/tugrahq/tugra/internal/oauth"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/server"
	"github.com/tugrahq/tugra/internal/session"
	"github.com/tugrahq/tugra/internal/signin"
	"github.com/tugrahq/tugra/internal/token"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger) // libraries log through the default logger
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Getenv, logger); err != nil {
		logger.Error("tugra stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(ctx context.Context, getenv func(string) string, logger *slog.Logger) error {
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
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
	if err := db.Migrate(ctx, pool); err != nil {
		return err
	}
	admin := directory.Admin{Email: cfg.AdminEmail, Username: cfg.AdminUsername, Password: cfg.AdminPassword}
	if err := directory.EnsureInitialAdmin(ctx, pool, admin, logger); err != nil {
		return err
	}
	recorder := audit.NewRecorder(pool, logger)
	meter := metrics.New(pool)
	recorder.Observe = meter.Event
	if file != nil {
		if _, err := declarative.Apply(ctx, pool, *file, recorder, logger); err != nil {
			return fmt.Errorf("%s: %w", cfg.ConfigPath, err)
		}
	}
	box, err := encrypt.New(cfg.EncryptionKey)
	if err != nil {
		return err
	}
	signingKeys := keys.NewStore(pool, box)
	issuer := token.NewIssuer(signingKeys)
	sessions := session.NewService(pool, box, issuer)
	direct := signin.NewEndpoint(pool, sessions, ratelimit.New(pool, box.Derive("ratelimit")), recorder, logger)
	maintenanceCtx, stopMaintenance := context.WithCancel(ctx)
	maintained := make(chan struct{})
	go func() {
		defer close(maintained)
		maintenance.Run(maintenanceCtx, logger, time.Minute,
			maintenance.Task{Name: "refresh tokens", Run: func(ctx context.Context) error { return session.Purge(ctx, pool) }},
			maintenance.Task{Name: "rate limits", Run: func(ctx context.Context) error { return ratelimit.Purge(ctx, pool) }},
			maintenance.Task{Name: "retired signing keys", Run: signingKeys.DeleteExpired},
		)
	}()
	defer func() {
		stopMaintenance()
		<-maintained
	}()
	l, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	logger.Info("listening", "address", l.Addr().String())
	return server.Serve(ctx, l, meter.Middleware(server.Handler(server.Options{
		Ready:      pool.Ping,
		Metrics:    meter.Handler(),
		PublicURL:  cfg.PublicURL,
		PublicKeys: signingKeys.Public,
		API:        api.New(pool, management.NewAuthenticator(pool, signingKeys, logger), signingKeys, cfg.PublicURL, recorder, logger).Handler(),
		Token:      oauth.NewTokenEndpoint(pool, issuer, sessions, recorder, logger).Serve,
		SignIn:     direct.Serve,
		SignOut:    direct.SignOut,

		ChangePassword: direct.ChangePassword,
	}, logger)), logger)
}
