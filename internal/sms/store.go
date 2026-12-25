package sms

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/egress"
	"github.com/tugrahq/tugra/internal/encrypt"
)

// Stored is what the API shows of the settings: the secret is not part of it.
type Stored struct {
	WebhookURL string
}

// Store keeps the settings in the database, the secret encrypted.
type Store struct {
	pool   *pgxpool.Pool
	box    *encrypt.Box
	egress egress.Options
}

// NewStore returns a Store that encrypts the secret with box and checks the
// URL by the options of internal/egress (the policy of the installation).
func NewStore(pool *pgxpool.Pool, box *encrypt.Box, o egress.Options) *Store {
	return &Store{pool: pool, box: box, egress: o}
}

// use binds the encrypted secret to its row.
const use = "sms_secret/" + directory.SystemTenant

// Get returns the settings, or directory.ErrNotFound.
func (s *Store) Get(ctx context.Context) (Stored, error) {
	row, err := dbgen.New(s.pool).GetSMSSettings(ctx, directory.SystemTenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, directory.ErrNotFound
	}
	if err != nil {
		return Stored{}, err
	}
	return Stored{WebhookURL: row.WebhookUrl}, nil
}

// Put replaces the settings. An empty secret keeps the stored one, if there is
// one: the secret only signs, so it cannot be sent anywhere that is useful
// without the receiver that knows it.
func (s *Store) Put(ctx context.Context, in Settings) error {
	if in.Secret == "" {
		old, err := dbgen.New(s.pool).GetSMSSettings(ctx, directory.SystemTenant)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return invalid("secret is required when there are no settings yet")
			}
			return err
		}
		plain, err := s.box.Open(old.Secret, use)
		if err != nil {
			return fmt.Errorf("SMS secret: %w", err)
		}
		in.Secret = string(plain)
	}
	if err := in.Validate(s.egress); err != nil {
		return err
	}
	return dbgen.New(s.pool).SetSMSSettings(ctx, dbgen.SetSMSSettingsParams{
		TenantID: directory.SystemTenant, WebhookUrl: in.WebhookURL, Secret: s.box.Seal([]byte(in.Secret), use),
	})
}

// Delete removes the settings, which turns the feature off.
func (s *Store) Delete(ctx context.Context) error {
	n, err := dbgen.New(s.pool).DeleteSMSSettings(ctx, directory.SystemTenant)
	if err == nil && n == 0 {
		err = directory.ErrNotFound
	}
	return err
}

// Effective returns the settings with the secret, or ErrNotConfigured.
func (s *Store) Effective(ctx context.Context) (Settings, error) {
	row, err := dbgen.New(s.pool).GetSMSSettings(ctx, directory.SystemTenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{}, ErrNotConfigured
	}
	if err != nil {
		return Settings{}, err
	}
	plain, err := s.box.Open(row.Secret, use)
	if err != nil {
		return Settings{}, fmt.Errorf("SMS secret: %w", err)
	}
	return Settings{WebhookURL: row.WebhookUrl, Secret: string(plain)}, nil
}

// Enabled says whether the installation has a webhook, so that a page may offer
// the feature.
func (s *Store) Enabled(ctx context.Context) (bool, error) {
	_, err := dbgen.New(s.pool).GetSMSSettings(ctx, directory.SystemTenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// Reencrypt encrypts the secret with the current key if it is under another
// one, and returns how many it moved. It is safe on every replica at once.
func (s *Store) Reencrypt(ctx context.Context) (int, error) {
	q := dbgen.New(s.pool)
	rows, err := q.SMSSecretsToReencrypt(ctx, s.box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, row := range rows {
		plain, err := s.box.Open(row.Secret, use)
		if err != nil {
			failed = append(failed, fmt.Errorf("SMS secret: %w", err))
			continue
		}
		n, err := q.ReencryptSMSSecret(ctx, dbgen.ReencryptSMSSecretParams{
			TenantID: row.TenantID, Previous: row.Secret, Secret: s.box.Seal(plain, use),
		})
		if err != nil {
			return moved, err
		}
		moved += int(n)
	}
	return moved, errors.Join(failed...)
}

// Pending counts the secrets that are not encrypted with the current key.
func (s *Store) Pending(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountSMSSecretsToReencrypt(ctx, s.box.CurrentPrefix())
}

// Name says what the store keeps encrypted, for messages.
func (s *Store) Name() string { return "SMS webhook secrets" }

// Unreadable counts the secrets that no configured encryption key can read.
func (s *Store) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountSMSSecretsUnderUnknownKey(ctx, s.box.Prefixes())
}
