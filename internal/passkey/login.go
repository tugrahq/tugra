package passkey

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/db/dbgen"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/onetime"
)

const (
	purposeLogin = "passkey_login"
	anyone       = "-"
)

var (
	// ErrAssertion reports a sign-in that cannot be finished: the ceremony is
	// unknown, expired, used or for another user, the response is not valid for
	// it, the passkey is not known in the tenant, or its user is not active. The
	// reasons are not told apart to the caller.
	ErrAssertion = errors.New("the passkey assertion is not valid")
	// ErrCloned reports an assertion whose signature counter did not go up
	// although the passkey has used one before: a copy of the key may exist. The
	// sign-in is refused and the passkey is marked. A passkey that always reports
	// 0, as a synced one does, is never refused for it.
	ErrCloned = errors.New("the signature counter of the passkey went back")
)

// Assertion is a sign-in with a passkey that was checked.
type Assertion struct {
	User    pgtype.UUID
	Passkey pgtype.UUID
	// UserVerified says that the authenticator checked the user (a PIN, a
	// fingerprint, a face) in this ceremony, besides the user being present.
	UserVerified bool
	// BackedUp says that the passkey is synced: it can be on more than one device.
	BackedUp bool
}

// BeginLogin starts a sign-in with a passkey for a user that is not known yet:
// the authenticator offers the passkeys that it has for this site. It returns
// the options for navigator.credentials.get() as JSON, and the ceremony, a
// one-time value that FinishLogin needs.
func (s *Store) BeginLogin(ctx context.Context, tenant string) (options []byte, token string, err error) {
	assertion, session, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return nil, "", fmt.Errorf("passkey: begin sign-in: %w", err)
	}
	return s.issue(ctx, tenant, anyone, assertion, session)
}

// BeginAssertion starts the use of a passkey as the second factor of a user
// whose password was right. It returns ErrNoUser if the user has no passkey.
func (s *Store) BeginAssertion(ctx context.Context, tenant string, user pgtype.UUID) (options []byte, token string, err error) {
	rows, err := dbgen.New(s.pool).ListPasskeys(ctx, dbgen.ListPasskeysParams{TenantID: tenant, UserID: user})
	if err != nil {
		return nil, "", err
	}
	if len(rows) == 0 {
		return nil, "", ErrNoUser
	}
	creds, err := credentials(rows)
	if err != nil {
		return nil, "", err
	}
	assertion, session, err := s.wa.BeginLogin(account{id: user, credentials: creds}, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return nil, "", fmt.Errorf("passkey: begin assertion: %w", err)
	}
	return s.issue(ctx, tenant, directory.UUIDString(user), assertion, session)
}

func (s *Store) issue(ctx context.Context, tenant, subject string, assertion *protocol.CredentialAssertion, session *webauthn.SessionData) ([]byte, string, error) {
	session.Expires = s.now().Add(CeremonyTTL)
	data, _ := json.Marshal(ceremony{Session: *session})
	// Not Replace: a sign-in page may be open in two tabs, and the ceremony of a
	// user that is not known yet belongs to nobody.
	token, err := s.tokens.Issue(ctx, onetime.Params{Tenant: tenant, Purpose: purposeLogin, Subject: subject, TTL: CeremonyTTL, Data: data})
	if err != nil {
		return nil, "", err
	}
	options, err := json.Marshal(assertion)
	return safeInScript(options), token, err
}

// FinishLogin ends a sign-in that BeginLogin started. The passkey is looked up
// in the tenant of the path, and the user handle that the authenticator keeps
// must be the user of that passkey: a credential of another tenant is unknown
// here, whatever it says.
func (s *Store) FinishLogin(ctx context.Context, tenant, ceremonyToken string, response []byte) (Assertion, error) {
	return s.finishAssertion(ctx, tenant, ceremonyToken, pgtype.UUID{}, response)
}

// FinishAssertion ends the use of a passkey as the second factor of user. The
// ceremony must have been started for the same user.
func (s *Store) FinishAssertion(ctx context.Context, tenant string, user pgtype.UUID, ceremonyToken string, response []byte) (Assertion, error) {
	return s.finishAssertion(ctx, tenant, ceremonyToken, user, response)
}

func (s *Store) finishAssertion(ctx context.Context, tenant, ceremonyToken string, want pgtype.UUID, response []byte) (Assertion, error) {
	subject := anyone
	if want.Valid {
		subject = directory.UUIDString(want)
	}
	used, err := s.tokens.Consume(ctx, tenant, purposeLogin, ceremonyToken)
	var c ceremony
	switch {
	case errors.Is(err, onetime.ErrInvalid):
		return Assertion{}, ErrAssertion
	case err != nil:
		return Assertion{}, err
	case used.Subject != subject || json.Unmarshal(used.Data, &c) != nil:
		return Assertion{}, ErrAssertion
	}
	if len(response) == 0 || len(response) > maxResponse {
		return Assertion{}, ErrAssertion
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return Assertion{}, ErrAssertion
	}
	q := dbgen.New(s.pool)
	row, err := q.GetPasskeyByCredential(ctx, dbgen.GetPasskeyByCredentialParams{TenantID: tenant, CredentialID: parsed.RawID})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return Assertion{}, ErrAssertion
	case err != nil:
		return Assertion{}, err
	case row.State != "active" || (want.Valid && row.UserID != want):
		return Assertion{}, ErrAssertion
	}
	// The user handle is the id of the user. It is read from the response, and
	// has to name the user whose passkey this is.
	if h := parsed.Response.UserHandle; len(h) > 0 && !bytes.Equal(h, handle(row.UserID)) {
		return Assertion{}, ErrAssertion
	}
	var cred webauthn.Credential
	if json.Unmarshal(row.Credential, &cred) != nil {
		return Assertion{}, ErrAssertion
	}
	var got *webauthn.Credential
	if want.Valid {
		rows, err := q.ListPasskeys(ctx, dbgen.ListPasskeysParams{TenantID: tenant, UserID: want})
		if err != nil {
			return Assertion{}, err
		}
		creds, err := credentials(rows)
		if err != nil {
			return Assertion{}, err
		}
		got, err = s.wa.ValidateLogin(account{id: want, credentials: creds}, c.Session, parsed)
		if err != nil {
			return Assertion{}, ErrAssertion
		}
	} else {
		if len(parsed.Response.UserHandle) == 0 {
			return Assertion{}, ErrAssertion
		}
		_, got, err = s.wa.ValidatePasskeyLogin(func(_, _ []byte) (webauthn.User, error) {
			return account{id: row.UserID, credentials: []webauthn.Credential{cred}}, nil
		}, c.Session, parsed)
		if err != nil {
			return Assertion{}, ErrAssertion
		}
	}
	return s.use(ctx, tenant, row.UserID, row.ID, got, parsed.Response.AuthenticatorData.Flags.HasUserVerified())
}

// use records the sign-in under the lock of the row, so that two sign-ins that
// run at once cannot both use the same counter.
func (s *Store) use(ctx context.Context, tenant string, user, id pgtype.UUID, got *webauthn.Credential, verified bool) (Assertion, error) {
	var out Assertion
	var cloned bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		q := dbgen.New(tx)
		stored, err := q.LockPasskey(ctx, dbgen.LockPasskeyParams{TenantID: tenant, ID: id})
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrAssertion
			}
			return err
		}
		next := int64(got.Authenticator.SignCount)
		if (stored > 0 || next > 0) && next <= stored {
			cloned = true
			return q.FlagPasskeyClone(ctx, dbgen.FlagPasskeyCloneParams{TenantID: tenant, ID: id})
		}
		record, err := json.Marshal(got)
		if err != nil {
			return err
		}
		out = Assertion{User: user, Passkey: id, UserVerified: verified, BackedUp: got.Flags.BackupState}
		return q.UsePasskey(ctx, dbgen.UsePasskeyParams{
			TenantID: tenant, ID: id, SignCount: next, Credential: record, BackupState: got.Flags.BackupState,
		})
	})
	if err != nil {
		return Assertion{}, err
	}
	if cloned {
		return Assertion{User: user, Passkey: id}, ErrCloned
	}
	return out, nil
}
