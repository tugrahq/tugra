package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/config"
	"github.com/tugrahq/tugra/internal/db"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/enrolcode"
	"github.com/tugrahq/tugra/internal/mail"
	"github.com/tugrahq/tugra/internal/notice"
	"github.com/tugrahq/tugra/internal/ratelimit"
	"github.com/tugrahq/tugra/internal/totp"
)

const mfaUsage = "usage: tugra mfa reset <login>\n       tugra mfa enrol-code <login>"

// executeMFA runs the command `tugra mfa` and returns its exit code. It resets
// the second factor of a system administrator, or issues the code that lets one
// without a factor set up the first, which the management API does not do for
// the system realm.
func executeMFA(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) != 2 || (args[0] != "reset" && args[0] != "enrol-code") || args[1] == "" {
		_, _ = fmt.Fprintln(stderr, mfaUsage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if args[0] == "enrol-code" {
		code, err := issueEnrolmentCode(ctx, getenv, args[1], slog.New(slog.NewJSONHandler(stderr, nil)))
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "tugra:", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Enrolment code: %s\nIt works once, for %d minutes. It is not stored: give it to the user now.\n",
			enrolcode.Format(code), int(enrolcode.TTL.Minutes()))
		return 0
	}
	user, err := resetMFA(ctx, getenv, args[1], slog.New(slog.NewJSONHandler(stderr, nil)))
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "tugra:", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "The second factor of user %s, with their passkeys, was removed and their sessions ended.\n", user)
	return 0
}

// resetMFA resets the user of the system realm with the login and returns the
// user id. It reads the environment of the server, but neither runs migrations
// nor applies the configuration file: that is the server's work.
func resetMFA(ctx context.Context, getenv func(string) string, login string, logger *slog.Logger) (string, error) {
	cfg, err := config.Load(getenv)
	if err != nil {
		return "", err
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL, logger)
	if err != nil {
		return "", err
	}
	defer pool.Close()
	box, err := encrypt.New(cfg.EncryptionKey, cfg.DecryptKeys...)
	if err != nil {
		return "", err
	}
	user, err := directory.UserByLogin(ctx, pool, directory.SystemTenant, login)
	if errors.Is(err, directory.ErrNotFound) {
		return "", errors.New("no user of the system realm has this login; users of a tenant are reset through the management API")
	}
	if err != nil {
		return "", err
	}
	factors := totp.NewStore(pool, box, ratelimit.New(pool, box.Derive("ratelimit")), logger)
	if err := factors.Reset(ctx, directory.SystemTenant, user.ID); err != nil {
		return "", err
	}
	// The notice is queued here and sent by the server, which delivers the queue.
	recorder := audit.NewRecorder(pool, logger)
	recorder.Notify = notice.New(notice.Options{Pool: pool, Logger: logger, Queue: mail.NewQueue(mail.QueueOptions{
		Pool: pool, Store: mail.NewStore(pool, box), Box: box, PublicURL: cfg.PublicURL, Logger: logger,
	})}).Observe
	recorder.Record(ctx, audit.Event{
		Tenant: directory.SystemTenant, Action: "user.mfa_reset", Outcome: audit.Success,
		Actor:  audit.Actor{Type: audit.CommandLine, ID: "mfa reset", Realm: directory.SystemTenant},
		Target: audit.Target{Type: "user", ID: user.Subject()},
	})
	return user.Subject(), nil
}

// issueEnrolmentCode issues the enrolment code of the user of the system realm
// with the login, and returns it. The user has no second factor yet.
func issueEnrolmentCode(ctx context.Context, getenv func(string) string, login string, logger *slog.Logger) (string, error) {
	cfg, err := config.Load(getenv)
	if err != nil {
		return "", err
	}
	pool, err := db.Open(ctx, cfg.DatabaseURL, logger)
	if err != nil {
		return "", err
	}
	defer pool.Close()
	box, err := encrypt.New(cfg.EncryptionKey, cfg.DecryptKeys...)
	if err != nil {
		return "", err
	}
	user, err := directory.UserByLogin(ctx, pool, directory.SystemTenant, login)
	if errors.Is(err, directory.ErrNotFound) {
		return "", errors.New("no user of the system realm has this login; the code of a user of a tenant is issued through the management API")
	}
	if err != nil {
		return "", err
	}
	factors := totp.NewStore(pool, box, ratelimit.New(pool, box.Derive("ratelimit")), logger)
	confirmed, err := factors.Confirmed(ctx, directory.SystemTenant, user.ID)
	if err != nil {
		return "", err
	}
	if confirmed {
		return "", errors.New("this user has a second factor already; reset it first")
	}
	code, err := enrolcode.NewStore(pool, box.Derive("enrolment-code")).Issue(ctx, directory.SystemTenant, user.ID, enrolcode.SourceAdmin)
	if err != nil {
		return "", err
	}
	audit.NewRecorder(pool, logger).Record(ctx, audit.Event{
		Tenant: directory.SystemTenant, Action: "user.mfa_enrol_code_issue", Outcome: audit.Success,
		Actor:  audit.Actor{Type: audit.CommandLine, ID: "mfa enrol-code", Realm: directory.SystemTenant},
		Target: audit.Target{Type: "user", ID: user.Subject()},
	})
	return code, nil
}
