package scim

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/tugrahq/tugra/internal/audit"
	"github.com/tugrahq/tugra/internal/directory"
)

// A SCIM group is a role of the tenant, and its members are the users who hold
// the role. The id of the group is the id of the role. A group has no
// permissions: SCIM cannot give a role more access, and a role that holds a
// tugra: permission is handled under the escalation rules of the management API.

type groupInput struct {
	DisplayName string `json:"displayName"`
	Members     []struct {
		Value string `json:"value"`
	} `json:"members"`
}

// memberIDs reads the user ids of the members.
func (in groupInput) memberIDs() ([]pgtype.UUID, error) {
	out := make([]pgtype.UUID, 0, len(in.Members))
	for _, m := range in.Members {
		id, err := userID(strings.TrimSpace(m.Value))
		if err != nil {
			return nil, invalid("invalidValue", "members.value is the id of a user")
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

type groupResource struct {
	Schemas     []string         `json:"schemas"`
	ID          string           `json:"id"`
	DisplayName string           `json:"displayName"`
	Members     []memberResource `json:"members,omitempty"`
	Meta        metaResource     `json:"meta"`
}

type memberResource struct {
	Value string `json:"value"`
	Ref   string `json:"$ref"`
	Type  string `json:"type"`
}

func (c *call) groupResource(g directory.Group) groupResource {
	r := groupResource{
		Schemas: []string{SchemaGroup}, ID: g.ID, DisplayName: g.Name,
		Meta: metaResource{
			ResourceType: "Group", Created: g.CreatedAt.UTC().Format(time.RFC3339), LastModified: g.UpdatedAt.UTC().Format(time.RFC3339),
			Location: c.location("Groups", g.ID),
		},
	}
	for _, m := range g.Members {
		id := uuidString(m)
		r.Members = append(r.Members, memberResource{Value: id, Ref: c.location("Users", id), Type: "User"})
	}
	return r
}

func uuidString(id pgtype.UUID) string { return directory.UUIDString(id) }

// document is the group as the JSON object that PATCH operations change. The
// members hold their ids only, so that an operation can name them the way an
// identity source does.
func groupDocument(g directory.Group) (map[string]any, error) {
	doc := map[string]any{"displayName": g.Name}
	if len(g.Members) > 0 {
		members := make([]any, len(g.Members))
		for i, m := range g.Members {
			members[i] = map[string]any{"value": uuidString(m)}
		}
		doc["members"] = members
	}
	return doc, nil
}

// groupFilter reads the filter of a list request: eq on displayName and id.
func groupFilter(raw string) (f directory.SCIMGroupFilter, none bool, err error) {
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
	for _, t := range terms {
		text, isText := t.Value.(string)
		if t.Path.URN != "" && t.Path.URN != strings.ToLower(SchemaGroup) || t.Op != "eq" || !t.HasValue || !isText || t.Path.Sub != "" {
			return f, false, invalid("invalidFilter", "only eq is supported, for displayName and id")
		}
		var dst **string
		switch t.Path.Attr {
		case "displayname":
			dst = &f.DisplayName
		case "id":
			dst = &f.ID
		default:
			return f, false, invalid("invalidFilter", "only eq is supported, for displayName and id")
		}
		if *dst != nil && **dst != text {
			none = true
		}
		*dst = &text
	}
	return f, none, nil
}

func (c *call) listGroups() (int, any, error) {
	start, count, err := c.pageParams()
	if err != nil {
		return 0, nil, err
	}
	filter, none, err := groupFilter(c.r.URL.Query().Get("filter"))
	if err != nil {
		return 0, nil, err
	}
	var (
		groups []directory.Group
		total  int64
	)
	if !none {
		if groups, total, err = directory.ListSCIMGroups(c.ctx(), c.o.Pool, c.tenant, filter, int64(start-1), count); err != nil {
			return 0, nil, err
		}
	}
	items := make([]groupResource, len(groups))
	for i, g := range groups {
		items[i] = c.groupResource(g)
	}
	return http.StatusOK, listResponse{Schemas: []string{schemaList}, TotalResults: total, StartIndex: start, ItemsPerPage: len(items), Resources: items}, nil
}

func (c *call) group() (directory.Group, error) {
	return directory.GetSCIMGroup(c.ctx(), c.o.Pool, c.tenant, c.r.PathValue("id"))
}

func (c *call) getGroup() (int, any, error) {
	g, err := c.group()
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, c.groupResource(g), nil
}

// mayChange applies the escalation rules to a change of an existing role.
func (c *call) mayChange(role directory.Group, action string) error {
	permissions, err := directory.RolePermissions(c.ctx(), c.o.Pool, c.tenant, role.ID)
	if err != nil {
		return err
	}
	if err := c.p.MayHandleRole(permissions, permissions); err != nil {
		c.record(action, audit.Denied, audit.Target{Type: "role", ID: role.ID}, nil)
		return err
	}
	return nil
}

// mayManage applies the rule that protects users who hold tugra: permissions
// that the client does not hold, to each user whose membership changes.
// Nothing is changed before every check has passed.
func (c *call) mayManage(roleID string, users []pgtype.UUID) error {
	for _, u := range users {
		access, err := directory.UserAccess(c.ctx(), c.o.Pool, c.tenant, u)
		if err != nil {
			return memberProblem(err)
		}
		if err := c.p.MayManageSubject(access.Permissions); err != nil {
			c.record("user.role_assign", audit.Denied, audit.Target{Type: "user", ID: uuidString(u)}, map[string]any{"role": roleID})
			return err
		}
	}
	return nil
}

func memberProblem(err error) error {
	if errors.Is(err, directory.ErrNotFound) || errors.Is(err, directory.ErrNoMember) {
		return invalid("invalidValue", "a member is not a user of the tenant")
	}
	return err
}

func (c *call) createGroup() (int, any, error) {
	var in groupInput
	if err := decode(c, &in); err != nil {
		return 0, nil, err
	}
	name := strings.TrimSpace(in.DisplayName)
	if name == "" {
		return 0, nil, invalid("invalidValue", "displayName is required")
	}
	id, err := directory.GroupID(name)
	if err != nil {
		return 0, nil, err
	}
	members, err := in.memberIDs()
	if err != nil {
		return 0, nil, err
	}
	// A new role holds no permissions, so only the members can be protected.
	if err := c.mayManage(id, members); err != nil {
		return 0, nil, err
	}
	g, err := directory.CreateSCIMGroup(c.ctx(), c.o.Pool, c.tenant, id, name, members)
	if err != nil {
		return 0, nil, memberProblem(err)
	}
	c.record("role.create", audit.Success, audit.Target{Type: "role", ID: g.ID}, map[string]any{"members": len(members)})
	for _, m := range members {
		c.record("user.role_assign", audit.Success, audit.Target{Type: "user", ID: uuidString(m)}, map[string]any{"role": g.ID})
	}
	c.w.Header().Set("Location", c.location("Groups", g.ID))
	return http.StatusCreated, c.groupResource(g), nil
}

func (c *call) replaceGroup() (int, any, error) {
	var in groupInput
	if err := decode(c, &in); err != nil {
		return 0, nil, err
	}
	before, err := c.group()
	if err != nil {
		return 0, nil, err
	}
	members, err := in.memberIDs()
	if err != nil {
		return 0, nil, err
	}
	return c.storeGroup(before, strings.TrimSpace(in.DisplayName), members)
}

func (c *call) patchGroup() (int, any, error) {
	var req patchRequest
	if err := decode(c, &req); err != nil {
		return 0, nil, err
	}
	if len(req.Operations) == 0 || len(req.Operations) > maxOperations {
		return 0, nil, invalid("invalidValue", "a PATCH request has 1 to %d operations", maxOperations)
	}
	before, err := c.group()
	if err != nil {
		return 0, nil, err
	}
	doc, err := groupDocument(before)
	if err != nil {
		return 0, nil, err
	}
	if err := applyOps(doc, groupDef, req.Operations); err != nil {
		return 0, nil, err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return 0, nil, err
	}
	var in groupInput
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&in); err != nil {
		return 0, nil, invalid("invalidValue", "the result of the operations is not a valid group: %s", jsonProblem(err))
	}
	members, err := in.memberIDs()
	if err != nil {
		return 0, nil, err
	}
	return c.storeGroup(before, strings.TrimSpace(in.DisplayName), members)
}

// storeGroup makes the group what the client describes: its name, and the
// users who hold the role.
func (c *call) storeGroup(before directory.Group, name string, members []pgtype.UUID) (int, any, error) {
	if name == "" {
		return 0, nil, invalid("invalidValue", "displayName is required")
	}
	var add, remove []pgtype.UUID
	for _, m := range members {
		if !slices.Contains(before.Members, m) {
			add = append(add, m)
		}
	}
	for _, m := range before.Members {
		if !slices.Contains(members, m) {
			remove = append(remove, m)
		}
	}
	changed := slices.Concat(add, remove)
	if name == before.Name && len(changed) == 0 {
		return http.StatusOK, c.groupResource(before), nil
	}
	if err := c.mayChange(before, "role.update"); err != nil {
		return 0, nil, err
	}
	if err := c.mayManage(before.ID, changed); err != nil {
		return 0, nil, err
	}
	_, after, err := directory.UpdateSCIMGroup(c.ctx(), c.o.Pool, c.tenant, before.ID, name, add, remove)
	if err != nil {
		return 0, nil, memberProblem(err)
	}
	target := audit.Target{Type: "role", ID: after.ID}
	if name != before.Name {
		c.record("role.update", audit.Success, target, map[string]any{"fields": []string{"name"}})
	}
	for _, m := range add {
		c.record("user.role_assign", audit.Success, audit.Target{Type: "user", ID: uuidString(m)}, map[string]any{"role": after.ID})
	}
	for _, m := range remove {
		c.record("user.role_remove", audit.Success, audit.Target{Type: "user", ID: uuidString(m)}, map[string]any{"role": after.ID})
	}
	return http.StatusOK, c.groupResource(after), nil
}

func (c *call) deleteGroup() (int, any, error) {
	g, err := c.group()
	if err != nil {
		return 0, nil, err
	}
	if err := c.mayChange(g, "role.delete"); err != nil {
		return 0, nil, err
	}
	if err := directory.DeleteRole(c.ctx(), c.o.Pool, c.tenant, g.ID); err != nil {
		return 0, nil, err
	}
	c.record("role.delete", audit.Success, audit.Target{Type: "role", ID: g.ID}, nil)
	return http.StatusNoContent, nil, nil
}
