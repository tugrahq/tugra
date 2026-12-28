package api

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/tugrahq/tugra/internal/directory"
)

// OpenAPI returns the OpenAPI 3 document of the management API. It is built from
// the route table and the body types, so it describes what the server does.
func OpenAPI() ([]byte, error) {
	doc := map[string]any{
		"openapi": "3.0.3",
		"info": map[string]any{
			"title":       "Tugra management API",
			"version":     "1",
			"description": "Manages tenants, users, roles, permissions and clients. Every call needs an access token for the audience `tugra`, in the `Authorization: Bearer` header. A token issued by a tenant manages that tenant. A token issued by the system realm manages all tenants and the instance. What the caller may do depends on its `tugra:` permissions, which are read from the database on each call.",
			"license":     map[string]any{"name": "Apache-2.0", "url": "https://www.apache.org/licenses/LICENSE-2.0.html"},
		},
		"servers": []any{map[string]any{"url": prefix}},
	}
	schemas := map[string]any{}
	paths := map[string]any{}
	for _, rt := range (&API{}).routes() {
		op := operation(rt, schemas)
		item, _ := paths[rt.path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[rt.path] = item
		}
		item[strings.ToLower(rt.method)] = op
	}
	schemas[reflect.TypeFor[errorResponse]().Name()] = schemaOf(reflect.TypeFor[errorResponse](), schemas)
	doc["paths"] = paths
	doc["components"] = map[string]any{
		"securitySchemes": map[string]any{"bearer": map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT", "description": "An access token for the audience `tugra`."}},
		"schemas":         schemas,
		"responses":       errorResponses(),
	}
	return json.MarshalIndent(doc, "", "  ")
}

var pathParam = regexp.MustCompile(`\{([a-z]+)\}`)

func operation(rt route, schemas map[string]any) map[string]any {
	name := runtime.FuncForPC(reflect.ValueOf(rt.handle).Pointer()).Name()
	op := map[string]any{
		"operationId":          name[strings.LastIndex(name, ".")+1:],
		"summary":              rt.summary,
		"tags":                 []string{rt.tag},
		"security":             []any{map[string]any{"bearer": []string{}}},
		"x-tugra-system-only":  !strings.Contains(rt.path, "{tenant}") && !rt.self,
		"x-tugra-serializable": rt.guarded,
	}
	if rt.permission != "" {
		op["x-tugra-permission"] = rt.permission
	}
	if rt.fullRights {
		op["description"] = "Needs every `tugra:` permission besides the one of the operation, because the change can take over any user."
	}
	var params []any
	for _, m := range pathParam.FindAllStringSubmatch(rt.path, -1) {
		schema := map[string]any{"type": "string"}
		if rule, ok := pathRules[m[1]]; ok {
			// Only a generic provider (a slug) has something to test.
			if m[1] == "provider" && strings.HasSuffix(rt.path, "/test") {
				rule = "provider_generic"
			}
			apply(schema, rule)
		}
		if m[1] == "slot" {
			schema = map[string]any{"type": "integer", "enum": []int{1, 2}}
		}
		params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": schema})
	}
	if rt.paged {
		after := map[string]any{"type": "string"}
		apply(after, cmp.Or(rt.cursor, "text"))
		params = append(params,
			map[string]any{"name": "limit", "in": "query", "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": maxLimit, "default": defaultLimit}},
			map[string]any{"name": "after", "in": "query", "description": "The `next` of the previous page.", "schema": after})
	}
	if rt.searches {
		params = append(params, map[string]any{"name": "q", "in": "query", "description": "Only the users whose email, username or name holds this text, in any case. It is plain text: `%` and `_` match themselves. At most 100 characters. Combines with `limit` and `after`.", "schema": map[string]any{"type": "string", "maxLength": maxSearch, "pattern": directory.NoControlPattern}})
	}
	for _, f := range rt.filters {
		params = append(params, map[string]any{"name": f.name, "in": "query", "description": f.doc, "schema": f.schema})
	}
	if len(params) > 0 {
		op["parameters"] = params
	}
	if rt.request != nil {
		op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref(reflect.TypeOf(rt.request), schemas)}}}
	}
	responses := map[string]any{}
	success := map[string]any{"description": "Done."}
	if rt.response != nil {
		success["content"] = map[string]any{"application/json": map[string]any{"schema": ref(reflect.TypeOf(rt.response), schemas)}}
	}
	responses[fmt.Sprint(rt.status)] = success
	for _, code := range errorCodes(rt) {
		responses[code] = map[string]any{"$ref": "#/components/responses/" + code}
	}
	op["responses"] = responses
	return op
}

func errorCodes(rt route) []string {
	codes := []string{"401", "403", "500"}
	if rt.request != nil || rt.paged || strings.Contains(rt.path, "{") {
		codes = append(codes, "400")
	}
	if strings.Contains(rt.path, "{") {
		codes = append(codes, "404")
	}
	if rt.sends {
		codes = append(codes, "422", "429")
	}
	if rt.limited {
		codes = append(codes, "429")
	}
	if rt.method != "GET" {
		codes = append(codes, "409")
	}
	return codes
}

func errorResponses() map[string]any {
	body := map[string]any{"application/json": map[string]any{"schema": map[string]any{"$ref": "#/components/schemas/errorResponse"}}}
	describe := map[string]string{
		"400": "The request is not valid: the body, a parameter or a value.",
		"401": "No valid management token. The `WWW-Authenticate` header says so.",
		"403": "The token lacks the permission (`insufficient_permission`), or the change would give the caller more than it holds (`escalation`), or only a system administrator may make it (`system_only`).",
		"404": "The tenant or the object does not exist.",
		"409": "The object already exists, a client already has two secrets, the configuration file defines the object (`managed_by_configuration`), no SMTP server is configured (`smtp_not_configured`), no SMS webhook is configured (`sms_not_configured`), or the user would have no way left to sign in (`last_sign_in_method`).",
		"422": "The test message was not sent (`smtp_failed` or `sms_failed`). The description says at which step.",
		"429": "Too many attempts (`rate_limited`). `Retry-After` says when to try again.",
		"500": "Something failed in Tugra. Nothing more is said about it.",
	}
	out := map[string]any{}
	for code, text := range describe {
		out[code] = map[string]any{"description": text, "content": body}
	}
	return out
}

func ref(t reflect.Type, schemas map[string]any) map[string]any {
	schemas[t.Name()] = schemaOf(t, schemas)
	return map[string]any{"$ref": "#/components/schemas/" + t.Name()}
}

// schemaOf describes a body type. A field without omitempty is required.
func schemaOf(t reflect.Type, schemas map[string]any) map[string]any {
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int16, reflect.Int32, reflect.Int64:
		return map[string]any{"type": "integer"}
	case reflect.Pointer:
		return schemaOf(t.Elem(), schemas)
	case reflect.Slice:
		return map[string]any{"type": "array", "items": schemaOf(t.Elem(), schemas)}
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": true}
	case reflect.Struct:
		properties := map[string]any{}
		var required []string
		fields := slices.Collect(t.Fields())
		// An embedded struct stands for its fields, as in the JSON. The body of
		// an answer embeds the type of the request (roleBody has the permissions
		// of roleInput), and what the server returns is not held to the rules
		// of what it accepts: a role holds permissions with the prefix tugra:,
		// which a request may not create.
		answers := map[string]bool{}
		isRequest := false
		for f := range t.Fields() {
			if f.Tag.Get("rule") != "" || f.Tag.Get("item") != "" {
				isRequest = true
			}
		}
		for i := 0; i < len(fields); i++ {
			if fields[i].Anonymous {
				// The request that embeds another request (samlClientCreate
				// adds an id to samlClientInput) keeps the rules of the
				// embedded fields: only the type that has no rule of its own is
				// an answer.
				for f := range fields[i].Type.Fields() {
					answers[f.Name] = !isRequest
				}
				fields = slices.Concat(fields[:i], slices.Collect(fields[i].Type.Fields()), fields[i+1:])
				i--
			}
		}
		for _, f := range fields {
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			var prop map[string]any
			if f.Type.Kind() == reflect.Struct {
				prop = ref(f.Type, schemas)
			} else if f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Struct {
				prop = map[string]any{"type": "array", "items": ref(f.Type.Elem(), schemas)}
			} else {
				prop = schemaOf(f.Type, schemas)
			}
			if doc := f.Tag.Get("doc"); doc != "" {
				prop["description"] = doc
			}
			if rule := f.Tag.Get("rule"); rule != "" && !answers[f.Name] {
				if rule == "metadata" {
					prop = map[string]any{"type": "object", "additionalProperties": map[string]any{"$ref": "#/components/schemas/MetadataValue"}}
					schemas["MetadataValue"] = metadataValue()
				} else {
					apply(prop, rule)
				}
				if doc := f.Tag.Get("doc"); doc != "" {
					prop["description"] = doc
				}
			}
			if enum := f.Tag.Get("enum"); enum != "" {
				prop["enum"] = strings.Split(enum, ",")
			}
			// A field that may be left out may also be null: the server reads
			// both as the empty value. This is for the fields of a request
			// (the ones with a rule), never of an answer.
			if isRequest && !answers[f.Name] &&
				(strings.Contains(opts, "omitempty") || f.Tag.Get("optional") != "") {
				prop["nullable"] = true
				if list, ok := prop["enum"].([]string); ok {
					values := make([]any, 0, len(list)+1)
					for _, v := range list {
						values = append(values, v)
					}
					// The empty string is the empty value as well (Go reads a
					// left out string and "" the same), so a value of the enum
					// may also be "".
					prop["enum"] = append(values, "", nil)
				}
			}
			if item := f.Tag.Get("item"); item != "" && !answers[f.Name] {
				apply(prop["items"].(map[string]any), item)
			}
			properties[name] = prop
			// A field the server reads as the empty value when it is left out
			// (tag optional) is not required in a request.
			if !strings.Contains(opts, "omitempty") && (f.Tag.Get("optional") == "" || answers[f.Name]) {
				required = append(required, name)
			}
		}
		schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
		if extra, ok := typeRules[t.Name()]; ok {
			maps.Copy(schema, extra)
		}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	}
	panic("api: no schema for " + t.String())
}
