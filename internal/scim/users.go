package scim

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
	"github.com/tugrahq/tugra/internal/identity"
	"github.com/tugrahq/tugra/internal/logsafe"
)

// flexBool reads a JSON boolean, and the text "True" and "False" that Entra ID
// sends in its place.
type flexBool bool

func (b *flexBool) UnmarshalJSON(raw []byte) error {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	switch v := v.(type) {
	case bool:
		*b = flexBool(v)
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true":
			*b = true
		case "false":
			*b = false
		default:
			return errors.New("not a boolean")
		}
	case nil:
	default:
		return errors.New("not a boolean")
	}
	return nil
}

// userInput is what a client sends about a user. Attributes that Tugra does not
// store are not read.
type userInput struct {
	ExternalID  string `json:"externalId"`
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	Name        *struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
	Emails []struct {
		Value   string   `json:"value"`
		Type    string   `json:"type"`
		Primary flexBool `json:"primary"`
	} `json:"emails"`
	Active *flexBool `json:"active"`
}

// profile maps the input to what Tugra stores. initial is the name of the user
// before the change, for a PATCH, so that the attribute that the client changed
// wins over the one it did not.
//
// The user name of Tugra is the username if the user has one, else the email
// address. A userName with an @ is the email address of the user, and emails is
// not read then. Any other userName is the username, and the email address is
// the primary one of emails, or the work one, or the first.
func (in userInput) profile(initial string) (directory.Profile, error) {
	userName := strings.TrimSpace(in.UserName)
	if userName == "" {
		return directory.Profile{}, invalid("invalidValue", "userName is required")
	}
	var p directory.Profile
	if strings.Contains(userName, "@") {
		p.Email = userName
	} else {
		p.Username = userName
		p.Email = in.pickEmail()
	}
	var given, family, formatted string
	if in.Name != nil {
		given, family, formatted = in.Name.GivenName, in.Name.FamilyName, in.Name.Formatted
	}
	p.Name = resolveName(initial, formatted, in.DisplayName, given, family)
	return p, nil
}

func (in userInput) pickEmail() string {
	var first, work string
	for _, e := range in.Emails {
		v := strings.TrimSpace(e.Value)
		switch {
		case v == "":
		case bool(e.Primary):
			return v
		case work == "" && strings.EqualFold(e.Type, "work"):
			work = v
		case first == "":
			first = v
		}
	}
	if work != "" {
		return work
	}
	return first
}

// resolveName picks the one name that Tugra stores. The formatted name wins
// over the display name, and either wins over the parts, unless it is the
// name the user had: then it was not changed, and a client that changed the
// other ones meant them. Parts of a name that has a given name or a family
// name only change it when both are there.
func resolveName(initial, formatted, display, given, family string) string {
	formatted, display = strings.TrimSpace(formatted), strings.TrimSpace(display)
	for _, c := range []string{formatted, display} {
		if c != "" && c != initial {
			return c
		}
	}
	given, family = strings.TrimSpace(given), strings.TrimSpace(family)
	if parts := strings.TrimSpace(given + " " + family); parts != "" && (given != "" && family != "" || initial == "") {
		return parts
	}
	for _, c := range []string{formatted, display} {
		if c != "" {
			return c
		}
	}
	return ""
}

func (in userInput) active() bool { return in.Active == nil || bool(*in.Active) }

// userResource is a user as SCIM describes them.
type userResource struct {
	Schemas     []string        `json:"schemas"`
	ID          string          `json:"id"`
	ExternalID  string          `json:"externalId,omitempty"`
	UserName    string          `json:"userName"`
	Name        *nameResource   `json:"name,omitempty"`
	DisplayName string          `json:"displayName,omitempty"`
	Emails      []emailResource `json:"emails,omitempty"`
	Active      bool            `json:"active"`
	Groups      []groupRef      `json:"groups,omitempty"`
	Meta        metaResource    `json:"meta"`
}

// groupRef is a role that the user holds. It is read only: the roles of a user
// change through the group, as the members of it.
type groupRef struct {
	Value   string `json:"value"`
	Ref     string `json:"$ref"`
	Display string `json:"display"`
	Type    string `json:"type"`
}

type nameResource struct {
	Formatted string `json:"formatted"`
}

type emailResource struct {
	Value   string `json:"value"`
	Type    string `json:"type"`
	Primary bool   `json:"primary"`
}

type metaResource struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created"`
	LastModified string `json:"lastModified"`
	Location     string `json:"location"`
}

func userName(u directory.User) string {
	if u.Username != "" {
		return u.Username
	}
	return u.Email
}

// userResource describes a user with the roles that they hold.
func (c *call) userResource(u directory.User, groups []directory.GroupRef) userResource {
	r := userResource{
		Schemas: []string{SchemaUser}, ID: u.Subject(), ExternalID: u.ExternalID, UserName: userName(u),
		DisplayName: u.Name, Active: u.State != "suspended",
		Meta: metaResource{
			ResourceType: "User", Created: u.CreatedAt.UTC().Format(time.RFC3339), LastModified: u.UpdatedAt.UTC().Format(time.RFC3339),
			Location: c.location("Users", u.Subject()),
		},
	}
	for _, g := range groups {
		r.Groups = append(r.Groups, groupRef{Value: g.ID, Ref: c.location("Groups", g.ID), Display: g.Name, Type: "direct"})
	}
	if u.Name != "" {
		r.Name = &nameResource{Formatted: u.Name}
	}
	if u.Email != "" {
		r.Emails = []emailResource{{Value: u.Email, Type: "work", Primary: true}}
	}
	return r
}

// withGroups describes one user, with their groups.
func (c *call) withGroups(u directory.User) (userResource, error) {
	groups, err := directory.SCIMUserGroups(c.ctx(), c.o.Pool, c.tenant, []pgtype.UUID{u.ID})
	if err != nil {
		return userResource{}, err
	}
	return c.userResource(u, groups[u.ID]), nil
}

// document is the user as the JSON object that PATCH operations change. It
// has no groups: they are read only.
func (c *call) document(u directory.User) (map[string]any, error) {
	raw, err := json.Marshal(c.userResource(u, nil))
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	return doc, json.Unmarshal(raw, &doc)
}

type listResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int64    `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    any      `json:"Resources"`
}

// filterOf turns the filter of a list request into a query. An expression that
// can match nothing, such as a userName that no user can have, returns none.
func userFilter(raw string) (f directory.SCIMFilter, none bool, err error) {
	if strings.TrimSpace(raw) == "" {
		return f, false, nil
	}
	node, err := ParseFilter(raw)
	if err != nil {
		return f, false, invalid("invalidFilter", "the filter is not valid: %s", strings.TrimPrefix(err.Error(), errSyntax.Error()+": "))
	}
	var terms []Compare
	if !flatten(node, &terms) {
		return f, false, invalid("invalidFilter", "the filter may only join comparisons with eq by and")
	}
	set := func(dst **string, v string) {
		if *dst != nil && **dst != v {
			none = true
		}
		*dst = &v
	}
	for _, t := range terms {
		if t.Path.URN != "" && t.Path.URN != strings.ToLower(SchemaUser) {
			return f, false, invalid("invalidFilter", "the filter names an attribute of another schema")
		}
		if t.Op != "eq" || !t.HasValue {
			return f, false, invalid("invalidFilter", "only eq is supported, for userName, externalId, id, active and emails.value")
		}
		text, isText := t.Value.(string)
		switch {
		case t.Path.Attr == "username" && t.Path.Sub == "" && isText:
			if strings.Contains(text, "@") {
				v, err := identity.Email(text)
				none = none || err != nil
				set(&f.UserName, v)
			} else {
				v, err := identity.Username(text)
				none = none || err != nil
				set(&f.UserName, v)
			}
		case t.Path.Attr == "externalid" && t.Path.Sub == "" && isText:
			set(&f.ExternalID, text)
		case t.Path.Attr == "emails" && t.Path.Sub == "value" && isText:
			v, err := identity.Email(text)
			none = none || err != nil
			set(&f.Email, v)
		case t.Path.Attr == "id" && t.Path.Sub == "" && isText:
			var id pgtype.UUID
			if err := id.Scan(text); err != nil {
				none = true
			}
			if f.ID != nil && *f.ID != id {
				none = true
			}
			f.ID = &id
		case t.Path.Attr == "active" && t.Path.Sub == "":
			b, isBool := t.Value.(bool)
			if !isBool {
				return f, false, invalid("invalidFilter", "active is compared with true or false")
			}
			if f.Active != nil && *f.Active != b {
				none = true
			}
			f.Active = &b
		default:
			return f, false, invalid("invalidFilter", "only eq is supported, for userName, externalId, id, active and emails.value")
		}
	}
	return f, none, nil
}

// flatten collects the comparisons of a conjunction. It reports false for any
// other expression.
func flatten(n Node, into *[]Compare) bool {
	switch n := n.(type) {
	case Compare:
		*into = append(*into, n)
		return true
	case And:
		return flatten(n.L, into) && flatten(n.R, into)
	}
	return false
}

// pageParams reads startIndex and count.
func (c *call) pageParams() (start, count int, err error) {
	q := c.r.URL.Query()
	start, count = 1, defaultCount
	if s := q.Get("startIndex"); s != "" {
		if start, err = strconv.Atoi(s); err != nil {
			return 0, 0, invalid("invalidValue", "startIndex is a number")
		}
		start = max(start, 1)
		if start > maxStartIndex {
			return 0, 0, invalid("invalidValue", "startIndex is at most %d", maxStartIndex)
		}
	}
	if s := q.Get("count"); s != "" {
		if count, err = strconv.Atoi(s); err != nil {
			return 0, 0, invalid("invalidValue", "count is a number")
		}
		count = min(max(count, 0), MaxCount)
	}
	return start, count, nil
}

func (c *call) listUsers() (int, any, error) {
	start, count, err := c.pageParams()
	if err != nil {
		return 0, nil, err
	}
	filter, none, err := userFilter(c.r.URL.Query().Get("filter"))
	if err != nil {
		return 0, nil, err
	}
	var (
		users []directory.User
		total int64
	)
	if !none {
		if users, total, err = directory.ListSCIMUsers(c.ctx(), c.o.Pool, c.tenant, filter, int64(start-1), count); err != nil {
			return 0, nil, err
		}
	}
	ids := make([]pgtype.UUID, len(users))
	for i, u := range users {
		ids[i] = u.ID
	}
	groups, err := directory.SCIMUserGroups(c.ctx(), c.o.Pool, c.tenant, ids)
	if err != nil {
		return 0, nil, err
	}
	items := make([]userResource, len(users))
	for i, u := range users {
		items[i] = c.userResource(u, groups[u.ID])
	}
	return http.StatusOK, listResponse{Schemas: []string{schemaList}, TotalResults: total, StartIndex: start, ItemsPerPage: len(items), Resources: items}, nil
}

// user reads a user of the tenant. A deleted user does not exist for SCIM.
func (c *call) user(id pgtype.UUID) (directory.User, error) {
	u, err := directory.GetUser(c.ctx(), c.o.Pool, c.tenant, id)
	if err == nil && u.State == "deleted" {
		err = directory.ErrNotFound
	}
	return u, err
}

func (c *call) getUser() (int, any, error) {
	id, err := userID(c.r.PathValue("id"))
	if err != nil {
		return 0, nil, err
	}
	u, err := c.user(id)
	if err != nil {
		return 0, nil, err
	}
	r, err := c.withGroups(u)
	return http.StatusOK, r, err
}

// manage reads the user in the path and applies the rule that protects users
// who hold tugra: permissions that the client does not hold.
func (c *call) manage(action string) (directory.User, error) {
	id, err := userID(c.r.PathValue("id"))
	if err != nil {
		return directory.User{}, err
	}
	u, err := c.user(id)
	if err != nil {
		return u, err
	}
	access, err := directory.UserAccess(c.ctx(), c.o.Pool, c.tenant, id)
	if err != nil {
		return u, err
	}
	if err := c.p.MayManageSubject(access.Permissions); err != nil {
		c.record(action, audit.Denied, audit.Target{Type: "user", ID: u.Subject()}, nil)
		return u, err
	}
	return u, nil
}

func (c *call) createUser() (int, any, error) {
	var in userInput
	if err := decode(c, &in); err != nil {
		return 0, nil, err
	}
	profile, err := in.profile("")
	if err != nil {
		return 0, nil, err
	}
	u, err := directory.CreateSCIMUser(c.ctx(), c.o.Pool, c.tenant, profile, strings.TrimSpace(in.ExternalID), in.active())
	if err != nil {
		return 0, nil, err
	}
	details := map[string]any{"active": in.active(), "email_verified": u.EmailVerified}
	if invited := c.invite(u); invited {
		details["invitation"] = "sent"
	}
	c.record("user.create", audit.Success, audit.Target{Type: "user", ID: u.Subject()}, details)
	c.w.Header().Set("Location", c.location("Users", u.Subject()))
	r, err := c.withGroups(u)
	return http.StatusCreated, r, err
}

// invite sends a user who has to choose a password the link to do so. The user
// exists whether it works or not: an identity source that is told of a failure
// would try again and make a second user.
func (c *call) invite(u directory.User) bool {
	if c.o.Invite == nil || u.State != "invited" || u.Email == "" {
		return false
	}
	if err := c.o.Invite(c.ctx(), c.tenant, u); err != nil {
		// The error names a step, never the address.
		c.o.Logger.Info("scim: no invitation was sent", "tenant", logsafe.Clean(c.tenant), "user", u.Subject(), "error", err.Error())
		return false
	}
	return true
}

func (c *call) replaceUser() (int, any, error) {
	var in userInput
	if err := decode(c, &in); err != nil {
		return 0, nil, err
	}
	before, err := c.manage("user.update")
	if err != nil {
		return 0, nil, err
	}
	profile, err := in.profile("")
	if err != nil {
		return 0, nil, err
	}
	return c.store(before, profile, strings.TrimSpace(in.ExternalID), in.active())
}

// store replaces what SCIM describes of a user, records the change and answers
// with the user.
func (c *call) store(before directory.User, profile directory.Profile, externalID string, active bool) (int, any, error) {
	change, err := directory.UpdateSCIMUser(c.ctx(), c.o.Pool, c.tenant, before.ID, profile, externalID, active)
	if err != nil {
		return 0, nil, err
	}
	after := change.After
	target := audit.Target{Type: "user", ID: after.Subject()}
	var fields []string
	if before.Email != after.Email {
		fields = append(fields, "email")
	}
	if before.Username != after.Username {
		fields = append(fields, "username")
	}
	if before.Name != after.Name {
		fields = append(fields, "name")
	}
	if before.ExternalID != after.ExternalID {
		fields = append(fields, "external_id")
	}
	if len(fields) > 0 || change.EmailVerified {
		details := map[string]any{"fields": append([]string{}, fields...), "email_verified": after.EmailVerified}
		if change.EmailVerified {
			// What the setting did: the address is verified because the source
			// says so. The rest is the pre-registration takeover rule.
			details["email_verified_by_source"] = true
			details["email_verified_before"] = before.EmailVerified
			if change.AccountCleaned {
				details["account_cleaned"] = true
			}
		}
		c.record("user.update", audit.Success, target, details)
	}
	if change.EmailChanged && before.Email != "" {
		c.o.Notices.EmailChanged(c.ctx(), c.tenant, before.ID, before.Email)
	}
	if (before.State == "suspended") != (after.State == "suspended") || before.State != after.State && change.AccountCleaned {
		c.record("user.state_set", audit.Success, target, map[string]any{"state": after.State})
	}
	if (before.State == "suspended" || change.AccountCleaned) && after.State == "invited" {
		c.invite(after)
	}
	r, err := c.withGroups(after)
	return http.StatusOK, r, err
}

type patchRequest struct {
	Operations []patchOp `json:"Operations"`
}

func (c *call) patchUser() (int, any, error) {
	var req patchRequest
	if err := decode(c, &req); err != nil {
		return 0, nil, err
	}
	if len(req.Operations) == 0 || len(req.Operations) > maxOperations {
		return 0, nil, invalid("invalidValue", "a PATCH request has 1 to %d operations", maxOperations)
	}
	before, err := c.manage("user.update")
	if err != nil {
		return 0, nil, err
	}
	doc, err := c.document(before)
	if err != nil {
		return 0, nil, err
	}
	if err := applyOps(doc, userDef, req.Operations); err != nil {
		return 0, nil, err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return 0, nil, err
	}
	var in userInput
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&in); err != nil {
		return 0, nil, invalid("invalidValue", "the result of the operations is not a valid user: %s", jsonProblem(err))
	}
	profile, err := in.profile(before.Name)
	if err != nil {
		return 0, nil, err
	}
	return c.store(before, profile, strings.TrimSpace(in.ExternalID), in.active())
}

func (c *call) deleteUser() (int, any, error) {
	u, err := c.manage("user.delete")
	if err != nil {
		return 0, nil, err
	}
	if err := directory.SetState(c.ctx(), c.o.Pool, c.tenant, u.ID, "deleted"); err != nil {
		return 0, nil, err
	}
	c.record("user.delete", audit.Success, audit.Target{Type: "user", ID: u.Subject()}, nil)
	return http.StatusNoContent, nil, nil
}
