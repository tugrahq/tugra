package ldapauth

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/encrypt"
	"github.com/tugrahq/tugra/internal/idpstore"
)

// Stored are the settings as they can be shown: the password is not part of
// them.
type Stored struct {
	Settings
	PasswordSet bool
}

// Store keeps the settings in the database, the password encrypted.
type Store struct {
	pool  *pgxpool.Pool
	box   *encrypt.Box
	check func(url string) error
}

// NewStore returns a Store that encrypts the password with box. check, if not
// nil, is applied to the URL of every write (Client.CheckReachable), so that a
// server that no connection could reach is refused when it is saved.
func NewStore(pool *pgxpool.Pool, box *encrypt.Box, check func(url string) error) *Store {
	return &Store{pool: pool, box: box, check: check}
}

// use binds an encrypted password to its row.
func use(tenant string) string { return "ldap_bind_password/" + tenant }

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func fromRow(r dbgen.GetLDAPSettingsRow) Settings {
	return Settings{
		Enabled: r.Enabled, URL: r.Url, CACert: r.CaCert, BindDN: r.BindDn,
		UserBase: r.UserBase, UserFilter: r.UserFilter, GroupFilter: r.GroupFilter,
		MailAttribute: r.MailAttribute, NameAttribute: r.NameAttribute, SubjectAttribute: r.SubjectAttribute,
		TimeoutSeconds: int(r.TimeoutSeconds), MaxConnections: int(r.MaxConnections),
		LDAPFirst: r.LdapFirst, AllowSignUp: r.AllowSignUp, LinkByEmail: r.LinkByEmail,
		DefaultRoles: nonNil(r.DefaultRoles), AllowedDomains: nonNil(r.AllowedDomains),
	}
}

// Get returns the settings of the tenant, or directory.ErrNotFound. The system
// realm has none.
func (s *Store) Get(ctx context.Context, tenant string) (Stored, error) {
	if tenant == directory.SystemTenant {
		return Stored{}, directory.ErrNotFound
	}
	r, err := dbgen.New(s.pool).GetLDAPSettings(ctx, tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return Stored{}, directory.ErrNotFound
	}
	if err != nil {
		return Stored{}, err
	}
	return Stored{Settings: fromRow(r), PasswordSet: len(r.BindPassword) > 0}, nil
}

// Effective returns the settings of the tenant with the password in clear, if
// the tenant has them and they are enabled. ok is false otherwise. It is for the
// sign-in. A password that cannot be read is an error that does not repeat it.
func (s *Store) Effective(ctx context.Context, tenant string) (set Settings, ok bool, err error) {
	if tenant == directory.SystemTenant {
		return Settings{}, false, nil
	}
	r, err := dbgen.New(s.pool).GetLDAPSettings(ctx, tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{}, false, nil
	}
	if err != nil {
		return Settings{}, false, err
	}
	if !r.Enabled {
		return Settings{}, false, nil
	}
	set = fromRow(r)
	password, err := s.box.Open(r.BindPassword, use(tenant))
	if err != nil {
		return Settings{}, false, fmt.Errorf("LDAP bind password of %s: %w", tenant, err)
	}
	set.BindPassword = string(password)
	return set, true, nil
}

// Test returns the settings of the tenant with the password in clear, enabled
// or not, or directory.ErrNotFound.
func (s *Store) Test(ctx context.Context, tenant string) (Settings, error) {
	if tenant == directory.SystemTenant {
		return Settings{}, directory.ErrNotFound
	}
	r, err := dbgen.New(s.pool).GetLDAPSettings(ctx, tenant)
	if errors.Is(err, pgx.ErrNoRows) {
		return Settings{}, directory.ErrNotFound
	}
	if err != nil {
		return Settings{}, err
	}
	set := fromRow(r)
	password, err := s.box.Open(r.BindPassword, use(tenant))
	if err != nil {
		return Settings{}, fmt.Errorf("LDAP bind password of %s: %w", tenant, err)
	}
	set.BindPassword = string(password)
	return set, nil
}

// Put replaces the settings of the tenant. An empty password stays if the
// server and the service account do, so that nobody can have the password sent
// to a server of their choice without knowing it.
func (s *Store) Put(ctx context.Context, tenant string, in Settings) error {
	if tenant == directory.SystemTenant {
		return directory.ErrNotFound
	}
	in = in.Normalized()
	if err := in.Validate(); err != nil {
		return err
	}
	if s.check != nil {
		if err := s.check(in.URL); err != nil {
			return err
		}
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if err := idpstore.RolesExist(ctx, q, tenant, in.DefaultRoles); err != nil {
			return err
		}
		var old *dbgen.LockLDAPSettingsRow
		row, err := q.LockLDAPSettings(ctx, tenant)
		switch {
		case err == nil:
			old = &row
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		var sealed []byte
		switch {
		case in.BindPassword != "":
			sealed = s.box.Seal([]byte(in.BindPassword), use(tenant))
		case old != nil && len(old.BindPassword) > 0 && old.Url == in.URL && old.BindDn == in.BindDN:
			sealed = old.BindPassword
		default:
			return invalid("bind_password is required, and again when the url or the bind_dn changes")
		}
		err = q.SetLDAPSettings(ctx, dbgen.SetLDAPSettingsParams{
			TenantID: tenant, Enabled: in.Enabled, Url: in.URL, CaCert: in.CACert, BindDn: in.BindDN, BindPassword: sealed,
			UserBase: in.UserBase, UserFilter: in.UserFilter, GroupFilter: in.GroupFilter,
			MailAttribute: in.MailAttribute, NameAttribute: in.NameAttribute, SubjectAttribute: in.SubjectAttribute,
			TimeoutSeconds: int32(in.TimeoutSeconds), MaxConnections: int32(in.MaxConnections),
			LdapFirst: in.LDAPFirst, AllowSignUp: in.AllowSignUp, LinkByEmail: in.LinkByEmail,
			DefaultRoles: in.DefaultRoles, AllowedDomains: in.AllowedDomains,
		})
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" { // no such tenant
			return directory.ErrNotFound
		}
		return err
	})
}

// Delete removes the settings of the tenant. People who signed in with the
// server keep their identities and cannot sign in with it until it is set up
// again.
func (s *Store) Delete(ctx context.Context, tenant string) error {
	if tenant == directory.SystemTenant {
		return directory.ErrNotFound
	}
	n, err := dbgen.New(s.pool).DeleteLDAPSettings(ctx, tenant)
	if err != nil {
		return err
	}
	if n == 0 {
		return directory.ErrNotFound
	}
	return nil
}

// Reencrypt encrypts the passwords that are under another key with the current
// one, and returns how many it moved. It is safe on every replica at once. A
// password it cannot read stays as it is and is in the error.
func (s *Store) Reencrypt(ctx context.Context) (int, error) {
	q := dbgen.New(s.pool)
	rows, err := q.LDAPPasswordsToReencrypt(ctx, s.box.CurrentPrefix())
	if err != nil {
		return 0, err
	}
	moved := 0
	var failed []error
	for _, row := range rows {
		password, err := s.box.Open(row.BindPassword, use(row.TenantID))
		if err != nil {
			failed = append(failed, fmt.Errorf("LDAP bind password of %s: %w", row.TenantID, err))
			continue
		}
		n, err := q.ReencryptLDAPPassword(ctx, dbgen.ReencryptLDAPPasswordParams{
			TenantID: row.TenantID, Previous: row.BindPassword, Password: s.box.Seal(password, use(row.TenantID)),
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
	return dbgen.New(s.pool).CountLDAPPasswordsToReencrypt(ctx, s.box.CurrentPrefix())
}

// Name says what the store keeps encrypted, for messages.
func (s *Store) Name() string { return "LDAP bind passwords" }

// Unreadable counts the passwords that no configured encryption key can read.
func (s *Store) Unreadable(ctx context.Context) (int64, error) {
	return dbgen.New(s.pool).CountLDAPPasswordsUnderUnknownKey(ctx, s.box.Prefixes())
}
