package scim

import (
	"net/http"
	"strings"
)

// The discovery documents say what the endpoint does, as RFC 7644 section 4
// asks. They hold only what Tugra implements: bulk, sort, ETag and password
// change are reported as unsupported, and so is everything that is not an
// attribute below (phone numbers, addresses, photos, ...).

func (c *call) meta(kind, id string) map[string]any {
	return map[string]any{"resourceType": kind, "location": c.o.PublicURL + "/t/" + c.tenant + "/scim/v2/" + map[string]string{
		"ServiceProviderConfig": "ServiceProviderConfig", "ResourceType": "ResourceTypes/" + id, "Schema": "Schemas/" + id,
	}[kind]}
}

func (c *call) serviceProviderConfig() (int, any, error) {
	return http.StatusOK, map[string]any{
		"schemas":          []string{schemaConfig},
		"documentationUri": "https://github.com/tugrahq/tugra/blob/main/docs/guides/scim.md",
		"patch":            map[string]any{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": MaxCount},
		"changePassword":   map[string]any{"supported": false},
		"sort":             map[string]any{"supported": false},
		"etag":             map[string]any{"supported": false},
		"authenticationSchemes": []map[string]any{{
			"type": "oauthbearertoken", "name": "OAuth Bearer Token", "primary": true,
			"description": "The access token of a client of the tenant, for the audience tugra, with tugra:scim:read and tugra:scim:write.",
			"specUri":     "https://www.rfc-editor.org/info/rfc6750",
		}},
		"meta": c.meta("ServiceProviderConfig", ""),
	}, nil
}

type resourceType struct {
	id, name, endpoint, description, schema string
}

func resourceTypes() []resourceType {
	return []resourceType{
		{"User", "User", "/Users", "A user of the tenant", SchemaUser},
		{"Group", "Group", "/Groups", "A role of the tenant, with the users who hold it", SchemaGroup},
	}
}

func (c *call) resourceTypeDoc(t resourceType) map[string]any {
	return map[string]any{
		"schemas": []string{schemaResourceType}, "id": t.id, "name": t.name, "endpoint": t.endpoint,
		"description": t.description, "schema": t.schema, "meta": c.meta("ResourceType", t.id),
	}
}

func (c *call) resourceTypes() (int, any, error) {
	all := resourceTypes()
	items := make([]map[string]any, len(all))
	for i, t := range all {
		items[i] = c.resourceTypeDoc(t)
	}
	return http.StatusOK, listResponse{Schemas: []string{schemaList}, TotalResults: int64(len(items)), StartIndex: 1, ItemsPerPage: len(items), Resources: items}, nil
}

func (c *call) resourceType() (int, any, error) {
	id := c.r.PathValue("id")
	for _, t := range resourceTypes() {
		if strings.EqualFold(t.id, id) {
			return http.StatusOK, c.resourceTypeDoc(t), nil
		}
	}
	return 0, nil, errNoResource
}

var errNoResource = newError(http.StatusNotFound, "", "the resource does not exist")

func attribute(name, kind, description string, extra map[string]any) map[string]any {
	a := map[string]any{
		"name": name, "type": kind, "multiValued": false, "description": description, "required": false,
		"caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none",
	}
	for k, v := range extra {
		a[k] = v
	}
	return a
}

func subAttribute(name, kind, description string, extra map[string]any) map[string]any {
	return attribute(name, kind, description, extra)
}

func userSchemaDoc() map[string]any {
	return map[string]any{
		"id": SchemaUser, "name": "User", "description": "A user of the tenant",
		"attributes": []map[string]any{
			attribute("userName", "string", "The username of the user, or their email address if they have no username. It is unique in the tenant. A value with an @ is the email address.",
				map[string]any{"required": true, "uniqueness": "server"}),
			attribute("externalId", "string", "The identifier that the identity source has for the user. It is unique in the tenant.",
				map[string]any{"caseExact": true, "uniqueness": "server"}),
			attribute("displayName", "string", "The name of the user.", nil),
			attribute("name", "complex", "The name of the user. Tugra keeps one name: formatted, else displayName, else givenName and familyName together.", map[string]any{
				"subAttributes": []map[string]any{
					subAttribute("formatted", "string", "The name as it is shown.", nil),
					subAttribute("givenName", "string", "The given name. Used together with familyName.", nil),
					subAttribute("familyName", "string", "The family name. Used together with givenName.", nil),
				},
			}),
			attribute("emails", "complex", "The email address of the user. Tugra keeps one: the primary, else the work one, else the first. It is ignored if userName holds an address.", map[string]any{
				"multiValued": true,
				"subAttributes": []map[string]any{
					subAttribute("value", "string", "The email address.", nil),
					subAttribute("type", "string", "work.", map[string]any{"canonicalValues": []string{"work"}}),
					subAttribute("primary", "boolean", "Always true for the address that Tugra keeps.", nil),
				},
			}),
			attribute("active", "boolean", "False for a suspended user. A user who has not chosen a password yet is active.", nil),
			attribute("groups", "complex", "The roles that the user holds. Read only: change them through the Group, as its members.", map[string]any{
				"multiValued": true, "mutability": "readOnly",
				"subAttributes": []map[string]any{
					subAttribute("value", "string", "The id of the role.", map[string]any{"mutability": "readOnly"}),
					subAttribute("$ref", "reference", "The address of the group.", map[string]any{"mutability": "readOnly"}),
					subAttribute("display", "string", "The name of the role.", map[string]any{"mutability": "readOnly"}),
					subAttribute("type", "string", "direct.", map[string]any{"mutability": "readOnly", "canonicalValues": []string{"direct"}}),
				},
			}),
		},
		"meta": map[string]any{"resourceType": "Schema"},
	}
}

func groupSchemaDoc() map[string]any {
	return map[string]any{
		"id": SchemaGroup, "name": "Group", "description": "A role of the tenant. The members are the users who hold it.",
		"attributes": []map[string]any{
			attribute("displayName", "string", "The name of the role. The id of the role is made from it when the group is created.", map[string]any{"required": true}),
			attribute("members", "complex", "The users who hold the role.", map[string]any{
				"multiValued": true,
				"subAttributes": []map[string]any{
					subAttribute("value", "string", "The id of the user.", map[string]any{"mutability": "immutable"}),
					subAttribute("$ref", "reference", "The address of the user.", map[string]any{"mutability": "readOnly"}),
					subAttribute("type", "string", "User.", map[string]any{"mutability": "readOnly", "canonicalValues": []string{"User"}}),
				},
			}),
		},
		"meta": map[string]any{"resourceType": "Schema"},
	}
}

func (c *call) schemaDocs() []map[string]any {
	docs := []map[string]any{userSchemaDoc(), groupSchemaDoc()}
	for _, d := range docs {
		d["schemas"] = []string{schemaSchema}
		d["meta"] = c.meta("Schema", d["id"].(string))
	}
	return docs
}

func (c *call) schemas() (int, any, error) {
	docs := c.schemaDocs()
	return http.StatusOK, listResponse{Schemas: []string{schemaList}, TotalResults: int64(len(docs)), StartIndex: 1, ItemsPerPage: len(docs), Resources: docs}, nil
}

func (c *call) schema() (int, any, error) {
	id := c.r.PathValue("id")
	for _, d := range c.schemaDocs() {
		if strings.EqualFold(d["id"].(string), id) {
			return http.StatusOK, d, nil
		}
	}
	return 0, nil, errNoResource
}
