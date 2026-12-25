// Package passkey keeps the passkeys (WebAuthn credentials) of the users. The
// protocol is the library go-webauthn: Tugra does not parse CBOR, COSE or
// attestation statements itself (see docs/decisions.md).
//
// One relying party ID serves the installation: the host of TUGRA_PUBLIC_URL.
// Tenants are paths on that host, so a credential belongs to a tenant in the
// data model, and every lookup names the tenant of the path. The public key is
// no secret and is kept as it is. A change of the host changes the relying
// party ID and breaks every credential, so CheckRelyingParty refuses to start
// with another host while passkeys exist.
package passkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/onetime"
)

const (
	// Max is how many passkeys a user may have.
	Max = 10
	// CeremonyTTL is how long a registration or a sign-in may take.
	CeremonyTTL = 5 * time.Minute
	// maxName is the longest name of a passkey, in characters.
	maxName = 60
	// DefaultName is the name of a passkey that the user did not name.
	DefaultName = "Passkey"
	// maxResponse is the largest response of an authenticator that is read.
	maxResponse = 16 << 10
)

// The purposes of the one-time tokens that hold the state of a ceremony.
const (
	purposeRegister = "passkey_register"
)

var (
	// ErrNoDomain reports a public URL whose host is an IP address: a browser
	// gives no passkey to an address, so the installation has no passkeys.
	ErrNoDomain = errors.New("passkey: the host of the public URL is an IP address, not a domain name")
	// ErrLimit reports that the user has Max passkeys.
	ErrLimit = errors.New("the user has the most passkeys that are allowed")
	// ErrTaken reports a credential that is registered already.
	ErrTaken = errors.New("the credential is registered already")
	// ErrCeremony reports a registration that cannot be finished: the ceremony
	// is unknown, expired, used or of another user, or the response of the
	// authenticator is not valid for it. The reasons are not told apart.
	ErrCeremony = errors.New("the passkey ceremony is not valid")
	// ErrNotFound reports a passkey that the user does not have.
	ErrNotFound = errors.New("no such passkey")
	// ErrNoUser reports that the tenant has no active user with the id.
	ErrNoUser = errors.New("no such active user")
)

// Passkey is a passkey as it is shown. It has no key material.
type Passkey struct {
	ID             pgtype.UUID
	Name           string
	CreatedAt      time.Time
	LastUsedAt     time.Time // zero if it was never used
	Transports     []string
	BackupEligible bool // a synced passkey: it can be on more than one device
	BackupState    bool
	UserVerified   bool
	CloneWarning   bool
}

// Store keeps the passkeys in the database.
type Store struct {
	pool   *pgxpool.Pool
	wa     *webauthn.WebAuthn
	rpID   string
	tokens *onetime.Store
	now    func() time.Time
}

// NewStore returns a Store whose relying party ID is the host of publicURL and
// whose only origin is the origin of publicURL.
func NewStore(pool *pgxpool.Pool, publicURL string) (*Store, error) {
	u, err := url.Parse(publicURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("passkey: the public URL has no host")
	}
	rp := strings.ToLower(u.Hostname())
	if net.ParseIP(rp) != nil {
		return nil, ErrNoDomain
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rp,
		RPDisplayName: "Tugra",
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
		// No attestation: Tugra wants the key, not the make of the device.
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkey: %w", err)
	}
	return &Store{pool: pool, wa: wa, rpID: rp, tokens: onetime.New(pool), now: time.Now}, nil
}

// RPID is the relying party ID, the host of the public URL.
func (s *Store) RPID() string { return s.rpID }

// CheckRelyingParty returns an error if passkeys exist that were made for
// another relying party ID: they could never work again, so the start is
// refused, and nobody finds out later at a sign-in.
func (s *Store) CheckRelyingParty(ctx context.Context) error {
	return CheckRelyingParty(ctx, s.pool, s.rpID)
}

// CheckRelyingParty is the check of the Store method for an installation that
// has no Store because its public URL has no domain name: rpID is then empty,
// and any passkey is refused.
func CheckRelyingParty(ctx context.Context, pool *pgxpool.Pool, rpID string) error {
	ids, err := dbgen.New(pool).PasskeyRelyingParties(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if id != rpID {
			return fmt.Errorf("passkeys exist for the host %q, but TUGRA_PUBLIC_URL has the host %q: "+
				"a passkey works only for the host it was made for. Restore the host, or remove every passkey first (see docs/guides/passkeys.md)", id, rpID)
		}
	}
	return nil
}

// account is the user of a ceremony, as the library wants it. The user handle
// is the id of the user, which is no secret and has no meaning outside the
// tenant.
type account struct {
	id          pgtype.UUID
	name        string
	displayName string
	credentials []webauthn.Credential
}

func (a account) WebAuthnID() []byte                         { return handle(a.id) }
func (a account) WebAuthnName() string                       { return a.name }
func (a account) WebAuthnDisplayName() string                { return a.displayName }
func (a account) WebAuthnCredentials() []webauthn.Credential { return a.credentials }

func handle(id pgtype.UUID) []byte { b := id.Bytes; return b[:] }

// ceremony is what a registration remembers between its two steps.
type ceremony struct {
	Session webauthn.SessionData `json:"session"`
}

// Begin starts the registration of a passkey for the user. It returns the
// options for navigator.credentials.create() as JSON, and the ceremony, a
// one-time value that Finish needs. The passkeys that the user has are
// excluded, so that one device is not registered twice. It returns ErrLimit if
// the user has Max passkeys and ErrNoUser if the user is not active.
func (s *Store) Begin(ctx context.Context, tenant string, user pgtype.UUID, name, displayName string) (options []byte, token string, err error) {
	q := dbgen.New(s.pool)
	state, err := userState(ctx, q, tenant, user)
	if err != nil {
		return nil, "", err
	}
	if state != "active" {
		return nil, "", ErrNoUser
	}
	rows, err := q.ListPasskeys(ctx, dbgen.ListPasskeysParams{TenantID: tenant, UserID: user})
	if err != nil {
		return nil, "", err
	}
	if len(rows) >= Max {
		return nil, "", ErrLimit
	}
	creds, err := credentials(rows)
	if err != nil {
		return nil, "", err
	}
	a := account{id: user, name: name, displayName: displayName, credentials: creds}
	creation, session, err := s.wa.BeginRegistration(a, webauthn.WithExclusions(webauthn.Credentials(creds).CredentialDescriptors()))
	if err != nil {
		return nil, "", fmt.Errorf("passkey: begin registration: %w", err)
	}
	session.Expires = s.now().Add(CeremonyTTL)
	data, _ := json.Marshal(ceremony{Session: *session})
	token, err = s.tokens.Issue(ctx, onetime.Params{
		Tenant: tenant, Purpose: purposeRegister, Subject: directory.UUIDString(user), TTL: CeremonyTTL, Data: data, Replace: true,
	})
	if err != nil {
		return nil, "", err
	}
	options, err = json.Marshal(creation)
	return safeInScript(options), token, err
}

// safeInScript makes JSON safe to put in a script element that the browser does
// not run: json.Marshal escapes <, > and &, and this is the check that nothing
// else that could end the element is left, whatever the library writes. Inside
// a JSON string the escapes mean the same character.
func safeInScript(b []byte) []byte {
	return []byte(strings.NewReplacer("<", `\u003c`, ">", `\u003e`, "&", `\u0026`, "\u2028", `\u2028`, "\u2029", `\u2029`).Replace(string(b)))
}

// Finish ends the registration that Begin started: it checks the response of
// the authenticator and keeps the passkey under the name (DefaultName if it is
// empty). Every reason why the response does not work is ErrCeremony. It
// returns ErrLimit, ErrTaken and ErrNoUser as Begin does.
func (s *Store) Finish(ctx context.Context, tenant string, user pgtype.UUID, ceremonyToken, name string, response []byte) (Passkey, error) {
	name, ok := cleanName(name)
	if !ok {
		return Passkey{}, ErrCeremony
	}
	used, err := s.tokens.Consume(ctx, tenant, purposeRegister, ceremonyToken)
	var c ceremony
	switch {
	case errors.Is(err, onetime.ErrInvalid):
		return Passkey{}, ErrCeremony
	case err != nil:
		return Passkey{}, err
	case used.Subject != directory.UUIDString(user) || json.Unmarshal(used.Data, &c) != nil:
		return Passkey{}, ErrCeremony
	}
	rows, err := dbgen.New(s.pool).ListPasskeys(ctx, dbgen.ListPasskeysParams{TenantID: tenant, UserID: user})
	if err != nil {
		return Passkey{}, err
	}
	creds, err := credentials(rows)
	if err != nil {
		return Passkey{}, err
	}
	parsed, err := parseCreation(response)
	if err != nil {
		return Passkey{}, ErrCeremony
	}
	cred, err := s.wa.CreateCredential(account{id: user, credentials: creds}, c.Session, parsed)
	if err != nil {
		return Passkey{}, ErrCeremony
	}
	return s.insert(ctx, tenant, user, name, cred)
}

// parseCreation reads the response of an authenticator to a registration. The
// body comes from a browser and is not trusted: its size is bounded here, and
// the library checks the rest.
func parseCreation(response []byte) (*protocol.ParsedCredentialCreationData, error) {
	if len(response) == 0 || len(response) > maxResponse {
		return nil, ErrCeremony
	}
	return protocol.ParseCredentialCreationResponseBytes(response)
}

func (s *Store) insert(ctx context.Context, tenant string, user pgtype.UUID, name string, cred *webauthn.Credential) (Passkey, error) {
	record, err := json.Marshal(cred)
	if err != nil {
		return Passkey{}, err
	}
	transports := make([]string, len(cred.Transport))
	for i, t := range cred.Transport {
		transports[i] = string(t)
	}
	var out Passkey
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		// The lock keeps a deletion of the user from leaving a passkey behind,
		// and two registrations at once from passing the limit.
		state, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenant, ID: user})
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && state != "active") {
			return ErrNoUser
		}
		if err != nil {
			return err
		}
		n, err := q.CountPasskeys(ctx, dbgen.CountPasskeysParams{TenantID: tenant, UserID: user})
		if err != nil {
			return err
		}
		if n >= Max {
			return ErrLimit
		}
		row, err := q.InsertPasskey(ctx, dbgen.InsertPasskeyParams{
			TenantID: tenant, UserID: user, CredentialID: cred.ID, RpID: s.rpID, Name: name, Credential: record,
			SignCount: int64(cred.Authenticator.SignCount), Transports: transports,
			BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState, UserVerified: cred.Flags.UserVerified,
		})
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrTaken
		}
		if err != nil {
			return err
		}
		out = Passkey{
			ID: row.ID, Name: name, CreatedAt: row.CreatedAt.Time, Transports: transports,
			BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState, UserVerified: cred.Flags.UserVerified,
		}
		return nil
	})
	return out, err
}

// List returns the passkeys of the user, oldest first.
func (s *Store) List(ctx context.Context, tenant string, user pgtype.UUID) ([]Passkey, error) {
	rows, err := dbgen.New(s.pool).ListPasskeys(ctx, dbgen.ListPasskeysParams{TenantID: tenant, UserID: user})
	if err != nil {
		return nil, err
	}
	out := make([]Passkey, len(rows))
	for i, r := range rows {
		out[i] = Passkey{
			ID: r.ID, Name: r.Name, CreatedAt: r.CreatedAt.Time, LastUsedAt: r.LastUsedAt.Time, Transports: r.Transports,
			BackupEligible: r.BackupEligible, BackupState: r.BackupState, UserVerified: r.UserVerified, CloneWarning: r.CloneWarning,
		}
	}
	return out, nil
}

// Count returns how many passkeys the user has.
func (s *Store) Count(ctx context.Context, tenant string, user pgtype.UUID) (int, error) {
	n, err := dbgen.New(s.pool).CountPasskeys(ctx, dbgen.CountPasskeysParams{TenantID: tenant, UserID: user})
	return int(n), err
}

// CountOf returns how many passkeys each of the users has; users without are
// left out.
func CountOf(ctx context.Context, pool *pgxpool.Pool, tenant string, users []pgtype.UUID) (map[pgtype.UUID]int, error) {
	rows, err := dbgen.New(pool).CountPasskeysOf(ctx, dbgen.CountPasskeysOfParams{TenantID: tenant, UserIds: users})
	if err != nil {
		return nil, err
	}
	out := make(map[pgtype.UUID]int, len(rows))
	for _, r := range rows {
		out[r.UserID] = int(r.Passkeys)
	}
	return out, nil
}

// Remove deletes a passkey of the user and returns its name. It returns
// ErrNotFound if the user does not have it. It asks for nothing: the caller has
// to be allowed to remove it.
func (s *Store) Remove(ctx context.Context, tenant string, user, id pgtype.UUID) (string, error) {
	var name string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		if _, err := q.LockUser(ctx, dbgen.LockUserParams{TenantID: tenant, ID: user}); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		row, err := q.GetPasskey(ctx, dbgen.GetPasskeyParams{TenantID: tenant, UserID: user, ID: id})
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		name = row.Name
		// The last way to sign in stays, as it does for an identity.
		if err := directory.RequireOtherSignInMethod(ctx, q, tenant, user, directory.SignInMethod{Kind: directory.MethodPasskey, ID: id}); err != nil {
			return err
		}
		n, err := q.DeletePasskey(ctx, dbgen.DeletePasskeyParams{TenantID: tenant, UserID: user, ID: id})
		if err == nil && n == 0 {
			err = ErrNotFound
		}
		return err
	})
	return name, err
}

// Purge deletes the passkeys of deleted users, which a replica of the previous
// release leaves behind.
func (s *Store) Purge(ctx context.Context) error { return Purge(ctx, s.pool) }

// Purge is the method of the Store for an installation that has none.
func Purge(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := dbgen.New(pool).PurgeDeletedUserPasskeys(ctx)
	return err
}

func userState(ctx context.Context, q *dbgen.Queries, tenant string, user pgtype.UUID) (string, error) {
	u, err := q.GetUser(ctx, dbgen.GetUserParams{TenantID: tenant, ID: user})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNoUser
	}
	return u.State, err
}

// credentials turns rows into the credentials that the library works with.
func credentials(rows []dbgen.ListPasskeysRow) ([]webauthn.Credential, error) {
	out := make([]webauthn.Credential, len(rows))
	for i, r := range rows {
		if err := json.Unmarshal(r.Credential, &out[i]); err != nil {
			return nil, fmt.Errorf("a passkey record of %s: %w", directory.UUIDString(r.ID), err)
		}
	}
	return out, nil
}

// cleanName returns the name as it is kept: trimmed, and DefaultName if empty.
// It refuses control characters and names that are too long.
func cleanName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return DefaultName, true
	}
	if utf8.RuneCountInString(name) > maxName || !utf8.ValidString(name) {
		return "", false
	}
	for _, r := range name {
		if unicode.IsControl(r) || !unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return "", false
		}
	}
	return name, true
}
