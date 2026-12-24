package api

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/pat"
	"github.com/tugrahq/tugra/internal/ratelimit"
)

// errNotForTokens refuses the personal access tokens of a caller that cannot
// have them, or that must not make them.
var errNotForTokens = errors.New("only a user of a tenant, signed in with a token or in the panel, manages their own personal access tokens: not a client, not the system realm and not a personal access token")

type tokenInput struct {
	Name          string   `json:"name" doc:"what the token is for, shown in the lists; 1 to 100 characters" rule:"token_name"`
	Scopes        []string `json:"scopes" doc:"what the token may do: any of the OpenID Connect scopes openid, profile and email, which UserInfo answers by, and permissions that the user holds now. The token never has more than the user holds at the moment of a call" rule:"token_scopes" item:"token_scope"`
	ExpiresInDays *int     `json:"expires_in_days,omitempty" doc:"the lifetime in days; 90 or the maximum of the tenant if that is shorter, when left out" rule:"token_days"`
	NeverExpires  bool     `json:"never_expires,omitempty" doc:"a token without an expiry, which only a tenant without a maximum (personal_access_token_max_days 0) allows"`
}

type tokenBody struct {
	ID         string   `json:"id" doc:"the id inside the token text, tgt_pat_<id>_<secret>"`
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	CreatedAt  string   `json:"created_at" doc:"RFC 3339"`
	ExpiresAt  string   `json:"expires_at,omitempty" doc:"RFC 3339; absent for a token that never expires"`
	Expired    bool     `json:"expired" doc:"the token has expired and no longer works"`
	LastUsedAt string   `json:"last_used_at,omitempty" doc:"RFC 3339, to the minute; absent if never used"`
	LastUsedIP string   `json:"last_used_ip,omitempty" doc:"the address of the last use"`
}

type tokenCreated struct {
	tokenBody
	Token string `json:"token" doc:"the token, tgt_pat_<id>_<secret>. It is shown here and never again: only its hash is stored"`
}

type tokenList struct {
	Items []tokenBody `json:"items"`
}

func toTokenBody(t directory.PersonalToken, now time.Time) tokenBody {
	at := func(v time.Time) string { return v.UTC().Format(time.RFC3339) }
	b := tokenBody{ID: t.ID, Name: t.Name, Scopes: nonNil(t.Scopes), CreatedAt: at(t.CreatedAt), Expired: t.Expired(now)}
	if !t.ExpiresAt.IsZero() {
		b.ExpiresAt = at(t.ExpiresAt)
	}
	if !t.LastUsedAt.IsZero() {
		b.LastUsedAt = at(t.LastUsedAt)
	}
	if t.LastUsedIP.IsValid() {
		b.LastUsedIP = t.LastUsedIP.String()
	}
	return b
}

func toTokenList(rows []directory.PersonalToken) tokenList {
	now := time.Now()
	out := tokenList{Items: make([]tokenBody, len(rows))}
	for i, t := range rows {
		out.Items[i] = toTokenBody(t, now)
	}
	return out
}

// listUserTokens answers for an administrator: the tokens of one user.
func listUserTokens(c *call) (any, error) {
	id, err := userID(c.param("user"))
	if err != nil {
		return nil, err
	}
	if _, err := c.user(id); err != nil {
		return nil, err
	}
	rows, err := directory.ListPersonalTokens(c.ctx(), c.pool, c.tenant, id)
	if err != nil {
		return nil, err
	}
	return toTokenList(rows), nil
}

// revokeUserToken revokes a token of a user. Taking access away needs no
// escalation check.
func revokeUserToken(c *call) (any, error) {
	id, err := userID(c.param("user"))
	if err != nil {
		return nil, err
	}
	if _, err := c.user(id); err != nil {
		return nil, err
	}
	c.targetType = "token"
	c.details = map[string]any{"user": directory.UUIDString(id), "by": "administrator"}
	return nil, directory.RevokePersonalToken(c.ctx(), c.pool, c.tenant, id, c.param("token"))
}

// self returns the user and the tenant of a caller who manages their own tokens.
func (c *call) selfUser() (string, pgtype.UUID, error) {
	var id pgtype.UUID
	if c.p.Client || c.p.Token != "" || c.p.System() || !identity.WellFormedTenantID(c.p.Realm) || id.Scan(c.p.Subject) != nil {
		return "", id, errNotForTokens
	}
	return c.p.Realm, id, nil
}

func listOwnTokens(c *call) (any, error) {
	tenant, id, err := c.selfUser()
	if err != nil {
		return nil, err
	}
	rows, err := directory.ListPersonalTokens(c.ctx(), c.pool, tenant, id)
	if err != nil {
		return nil, err
	}
	return toTokenList(rows), nil
}

func createOwnToken(c *call) (any, error) {
	in, err := decode[tokenInput](c)
	if err != nil {
		return nil, err
	}
	tenant, id, err := c.selfUser()
	if err != nil {
		return nil, err
	}
	if c.mail.Limiter != nil {
		if _, err := c.mail.Limiter.Allow(c.ctx(), ratelimit.PersonalTokenCreate, tenant, ratelimit.Subjects{ID: c.p.Subject}); err != nil {
			return nil, err
		}
	}
	tokenID, secret, text := pat.Generate()
	made, err := directory.CreatePersonalToken(c.ctx(), c.pool, tenant, id, tokenID, pat.Hash(secret), directory.NewPersonalToken{Name: in.Name, Scopes: in.Scopes, Days: in.ExpiresInDays, Never: in.NeverExpires}, time.Now())
	if err != nil {
		return nil, err
	}
	c.target, c.targetType = made.ID, "token"
	c.details = map[string]any{"scopes": made.Scopes, "expires": !made.ExpiresAt.IsZero(), "user": c.p.Subject}
	return tokenCreated{tokenBody: toTokenBody(made, time.Now()), Token: text}, nil
}

func deleteOwnToken(c *call) (any, error) {
	tenant, id, err := c.selfUser()
	if err != nil {
		return nil, err
	}
	c.targetType = "token"
	c.details = map[string]any{"user": c.p.Subject}
	return nil, directory.RevokePersonalToken(c.ctx(), c.pool, tenant, id, c.param("token"))
}
