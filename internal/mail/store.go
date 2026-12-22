package mail

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
)

// ErrNotConfigured reports that neither the tenant nor the system has settings.
var ErrNotConfigured = errors.New("no SMTP server is configured")

// Stored are the settings of one tenant as they can be shown: the password is
// not part of them.
type Stored struct {
	Settings
	PasswordSet bool
	// Locked means that the configuration file defines them.
	Locked bool
}

// Effective are the settings that send the mail of a tenant, password included.
type Effective struct {
	Settings
	// Trusted settings were written by a system administrator or the
	// configuration file. Only they may name a server in a private network.
	Trusted bool
	// SenderForbidden means that the From address is of a domain that the
	// system no longer allows to the tenant.
	SenderForbidden bool
}

// Store keeps the settings in the database, passwords encrypted.
type Store struct {
	pool *pgxpool.Pool
	box  *encrypt.Box
}

// NewStore returns a Store that encrypts passwords with box.
func NewStore(pool *pgxpool.Pool, box *encrypt.Box) *Store { return &Store{pool: pool, box: box} }

// use binds an encrypted password to its row.
func use(tenant string) string { return "smtp_password/" + tenant }

func fromRow(row dbgen.GetSMTPSettingsRow) Settings {
	s := Settings{
		Host: row.Host, Port: int(row.Port), Security: row.Security, Username: row.Username,
		From: row.FromAddress, FromName: row.FromName,
	}
	if len(row.AllowedSenderDomains) > 0 {
		s.AllowedSenderDomains = row.AllowedSenderDomains
	}
	return s
}

// Get returns the settings of the tenant itself, or directory.ErrNotFound.
func (s *Store) Get(ctx context.Context, tenant string) (Stored, error) {
	row, err := dbgen.New(s.pool).GetSMTPSettings(ctx, tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, directory.ErrNotFound
	}
	if err != nil {
		return Stored{}, err
	}
	return Stored{Settings: fromRow(row), PasswordSet: len(row.Password) > 0, Locked: row.ConfigLocked}, nil
}

// Put replaces the settings of the tenant. trusted is true for a system
// administrator. An empty password keeps the stored one if the server and the
// username stay as they are, so that nobody can have a password sent to a
// server of their choice without knowing it.
func (s *Store) Put(ctx context.Context, tenant string, in Settings, trusted bool) error {
	in = in.Normalized()
	if err := in.Validate(tenant); err != nil {
		return err
	}
	if !trusted && internalHost(in.Host) {
		return invalid("only a system administrator or the configuration file can use a server in a private network")
	}
	return s.change(ctx, tenant, func(q *dbgen.Queries, old *dbgen.GetSMTPSettingsRow) error {
		if !trusted && tenant != directory.SystemTenant {
			forbidden, err := senderForbidden(ctx, q, in.From)
			if err != nil {
				return err
			}
			if forbidden {
				return invalid("the domain of from is not one that the system administrator allows")
			}
		}
		sealed := []byte{}
		switch {
		case in.Username == "":
			if in.Password != "" {
				return invalid("a password needs a username")
			}
		case in.Password != "":
			sealed = s.box.Seal([]byte(in.Password), use(tenant))
		case old != nil && len(old.Password) > 0 && old.Host == in.Host && int(old.Port) == in.Port &&
			old.Security == in.Security && old.Username == in.Username:
			sealed = old.Password
		default:
			return invalid("password is required with a username, and again when the host, port, security or username changes")
		}
		return q.SetSMTPSettings(ctx, params(tenant, in, sealed, trusted, false))
	})
}

// Delete removes the settings of the tenant, so that those of the system apply.
func (s *Store) Delete(ctx context.Context, tenant string) error {
	return s.change(ctx, tenant, func(q *dbgen.Queries, old *dbgen.GetSMTPSettingsRow) error {
		if old == nil {
			return directory.ErrNotFound
		}
		_, err := q.DeleteSMTPSettings(ctx, tenant)
		return err
	})
}

// change runs fn with the row of the tenant held, or refuses if the
// configuration file defines it. It cannot run while the file is applied.
func (s *Store) change(ctx context.Context, tenant string, fn func(*dbgen.Queries, *dbgen.GetSMTPSettingsRow) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := q.LockConfigShared(ctx); err != nil {
			return err
		}
		var old *dbgen.GetSMTPSettingsRow
		row, err := q.LockSMTPSettings(ctx, tenant)
		switch {
		case err == nil:
			if row.ConfigLocked {
				return directory.ErrManaged
			}
			current := dbgen.GetSMTPSettingsRow(row)
			old = &current
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		return fn(q, old)
	})
}

func params(tenant string, s Settings, sealed []byte, trusted, locked bool) dbgen.SetSMTPSettingsParams {
	return dbgen.SetSMTPSettingsParams{
		TenantID: tenant, Host: s.Host, Port: int32(s.Port), Security: s.Security, Username: s.Username, Password: sealed,
		FromAddress: s.From, FromName: s.FromName, AllowedSenderDomains: append([]string{}, s.AllowedSenderDomains...),
		Trusted: trusted, ConfigLocked: locked,
	}
}

func senderForbidden(ctx context.Context, q *dbgen.Queries, from string) (bool, error) {
	system, err := q.GetSMTPSettings(ctx, directory.SystemTenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	allowed := system.AllowedSenderDomains
	return len(allowed) > 0 && !slices.Contains(allowed, domain(from)), nil
}

// Effective returns the settings that send the mail of the tenant: its own, or
// else those of the system.
func (s *Store) Effective(ctx context.Context, tenant string) (Effective, error) {
	q := dbgen.New(s.pool)
	source := tenant
	row, err := q.GetSMTPSettings(ctx, source)
	if errors.Is(err, pgx.ErrNoRows) {
		source = directory.SystemTenant
		row, err = q.GetSMTPSettings(ctx, source)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return Effective{}, ErrNotConfigured
	}
	if err != nil {
		return Effective{}, err
	}
	out := Effective{Settings: fromRow(row), Trusted: row.Trusted}
	if len(row.Password) > 0 {
		password, err := s.box.Open(row.Password, use(source))
		if err != nil {
			return Effective{}, fmt.Errorf("SMTP password of %s: %w", source, err)
		}
		out.Password = string(password)
	}
	if !row.Trusted && source != directory.SystemTenant {
		if out.SenderForbidden, err = senderForbidden(ctx, q, out.From); err != nil {
			return Effective{}, err
		}
	}
	return out, nil
}

// Reencrypt encrypts the passwords that are under another key with the current
// one, and returns how many it moved. It is safe on every replica at once. A
// password it cannot read stays as it is and is in the error.
func (s *Store) Reencrypt(ctx context.Context) (int, error) {
	q := dbgen.New(s.pool)
	rows, err := q.SMTPPasswordsToReencrypt(ctx, s.box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, row := range rows {
		password, err := s.box.Open(row.Password, use(row.TenantID))
		if err != nil {
			failed = append(failed, fmt.Errorf("SMTP password of %s: %w", row.TenantID, err))
			continue
		}
		n, err := q.ReencryptSMTPPassword(ctx, dbgen.ReencryptSMTPPasswordParams{
			TenantID: row.TenantID, Previous: row.Password, Password: s.box.Seal(password, use(row.TenantID)),
		})
		if err != nil {
			return moved, err
		}
		moved += int(n)
	}
	return moved, errors.Join(failed...)
}

// Pending counts the passwords that are not encrypted with the current key.
func (s *Store) Pending(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountSMTPPasswordsToReencrypt(ctx, s.box.CurrentPrefix())
}

// Name says what the store keeps encrypted, for messages.
func (s *Store) Name() string { return "SMTP passwords" }

// Unreadable counts the passwords that no configured encryption key can read.
func (s *Store) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountSMTPPasswordsUnderUnknownKey(ctx, s.box.Prefixes())
}
