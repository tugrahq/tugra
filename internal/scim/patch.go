package scim

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
)

// attrDef describes an attribute that Tugra stores.
type attrDef struct {
	// name is the canonical spelling.
	name string
	// multi is true for an attribute that is a list of objects.
	multi bool
	// subs are the sub-attributes of a complex attribute, by lower case name.
	// Nil for a simple attribute.
	subs map[string]string
}

func (d attrDef) complex() bool { return d.subs != nil }

// schemaDef is what a PATCH request may change on one kind of resource.
type schemaDef struct {
	urn   string
	attrs map[string]attrDef
}

func subs(names ...string) map[string]string {
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = n
	}
	return m
}

func simple(names ...string) map[string]attrDef {
	m := make(map[string]attrDef, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = attrDef{name: n}
	}
	return m
}

var groupDef = func() schemaDef {
	attrs := simple("displayName", "externalId")
	attrs["members"] = attrDef{name: "members", multi: true, subs: subs("value", "display", "type", "$ref")}
	return schemaDef{urn: strings.ToLower(SchemaGroup), attrs: attrs}
}()

var userDef = func() schemaDef {
	attrs := simple("userName", "externalId", "displayName", "active")
	attrs["name"] = attrDef{name: "name", subs: subs("formatted", "givenName", "familyName")}
	attrs["emails"] = attrDef{name: "emails", multi: true, subs: subs("value", "type", "primary", "display")}
	return schemaDef{urn: strings.ToLower(SchemaUser), attrs: attrs}
}()

type patchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

// applyOps applies the operations of a PATCH request to doc, the resource as a
// JSON object, in order. Attributes that Tugra does not store are left out of
// the document and operations on them are accepted and ignored: an identity
// source sends many, and the specification allows a server to ignore what it
// does not support.
func applyOps(doc map[string]any, def schemaDef, ops []patchOp) error {
	for _, op := range ops {
		kind := strings.ToLower(strings.TrimSpace(op.Op))
		if kind != "add" && kind != "replace" && kind != "remove" {
			return invalid("invalidSyntax", "an operation is add, replace or remove")
		}
		var value any
		if len(op.Value) > 0 {
			if err := json.Unmarshal(op.Value, &value); err != nil {
				return invalid("invalidValue", "the value of an operation is not JSON")
			}
		}
		if strings.TrimSpace(op.Path) == "" {
			if kind == "remove" {
				return invalid("noTarget", "a remove operation needs a path")
			}
			members, ok := value.(map[string]any)
			if !ok {
				return invalid("invalidValue", "an operation without a path needs an object as its value")
			}
			// Sorted, so that the result does not depend on the order of a map.
			for _, key := range slices.Sorted(maps.Keys(members)) {
				if err := applyOne(doc, def, kind, key, members[key]); err != nil {
					return err
				}
			}
			continue
		}
		if err := applyOne(doc, def, kind, op.Path, value); err != nil {
			return err
		}
	}
	return nil
}

func applyOne(doc map[string]any, def schemaDef, kind, path string, value any) error {
	pp, err := ParsePath(path)
	if err != nil {
		return invalid("invalidPath", "the path %q is not valid: %s", truncate(path), strings.TrimPrefix(err.Error(), errSyntax.Error()+": "))
	}
	if pp.URN != "" && pp.URN != def.urn {
		return nil // an attribute of an extension schema
	}
	attr, ok := def.attrs[pp.Attr]
	if !ok {
		return nil
	}
	if pp.Sub != "" {
		sub, ok := attr.subs[pp.Sub]
		if !ok {
			if attr.complex() {
				return nil
			}
			return invalid("invalidPath", "%s has no sub-attributes", attr.name)
		}
		pp.Sub = sub
	}
	switch {
	case attr.multi:
		return applyMulti(doc, attr, pp, kind, value)
	case pp.Filter != nil:
		return invalid("invalidPath", "%s is not multi-valued, so it takes no filter", attr.name)
	case !attr.complex() || pp.Sub == "":
		return applyAttr(doc, attr, kind, value)
	default:
		obj, _ := doc[attr.name].(map[string]any)
		if kind == "remove" {
			delete(obj, pp.Sub)
			return nil
		}
		if obj == nil {
			obj = map[string]any{}
			doc[attr.name] = obj
		}
		obj[pp.Sub] = value
		return nil
	}
}

// applyAttr changes an attribute as a whole.
func applyAttr(doc map[string]any, attr attrDef, kind string, value any) error {
	if kind == "remove" {
		delete(doc, attr.name)
		return nil
	}
	if !attr.complex() {
		doc[attr.name] = value
		return nil
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return invalid("invalidValue", "%s takes an object", attr.name)
	}
	// Names are case insensitive, and only those that Tugra stores are kept.
	clean := map[string]any{}
	for k, v := range obj {
		if sub, ok := attr.subs[strings.ToLower(k)]; ok {
			clean[sub] = v
		}
	}
	if existing, _ := doc[attr.name].(map[string]any); existing != nil && kind == "add" {
		maps.Copy(existing, clean)
		return nil
	}
	doc[attr.name] = clean
	return nil
}

// elements returns the list that doc holds for a multi-valued attribute.
func elements(doc map[string]any, attr attrDef) []map[string]any {
	list, _ := doc[attr.name].([]any)
	out := make([]map[string]any, 0, len(list))
	for _, e := range list {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func store(doc map[string]any, attr attrDef, list []map[string]any) {
	if len(list) == 0 {
		delete(doc, attr.name)
		return
	}
	out := make([]any, len(list))
	for i, e := range list {
		out[i] = e
	}
	doc[attr.name] = out
}

// asElements reads the value of an operation on a multi-valued attribute: an
// object, or a list of objects.
func asElements(attr attrDef, value any) ([]map[string]any, error) {
	var items []any
	switch v := value.(type) {
	case []any:
		items = v
	case map[string]any:
		items = []any{v}
	default:
		return nil, invalid("invalidValue", "%s takes an object or a list of objects", attr.name)
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, invalid("invalidValue", "%s takes a list of objects", attr.name)
		}
		clean := map[string]any{}
		for k, v := range obj {
			if sub, ok := attr.subs[strings.ToLower(k)]; ok {
				clean[sub] = v
			}
		}
		out = append(out, clean)
	}
	return out, nil
}

func applyMulti(doc map[string]any, attr attrDef, pp PatchPath, kind string, value any) error {
	current := elements(doc, attr)
	if pp.Filter == nil {
		if pp.Sub != "" {
			return invalid("invalidPath", "a sub-attribute of %s needs a filter to say which element", attr.name)
		}
		switch kind {
		case "remove":
			if value == nil {
				delete(doc, attr.name)
				return nil
			}
			// Entra ID removes members by listing them in the value.
			list, err := asElements(attr, value)
			if err != nil {
				return err
			}
			kept := current[:0:0]
			for _, e := range current {
				if !slices.ContainsFunc(list, func(gone map[string]any) bool { return contains(e, gone) }) {
					kept = append(kept, e)
				}
			}
			store(doc, attr, kept)
		case "replace":
			list, err := asElements(attr, value)
			if err != nil {
				return err
			}
			store(doc, attr, list)
		default:
			list, err := asElements(attr, value)
			if err != nil {
				return err
			}
			for _, e := range list {
				if !slices.ContainsFunc(current, func(have map[string]any) bool { return reflect.DeepEqual(have, e) }) {
					current = append(current, e)
				}
			}
			store(doc, attr, current)
		}
		return nil
	}
	var matched []int
	for i, e := range current {
		ok, err := matches(e, pp.Filter)
		if err != nil {
			return err
		}
		if ok {
			matched = append(matched, i)
		}
	}
	switch kind {
	case "remove":
		if pp.Sub != "" {
			for _, i := range matched {
				delete(current[i], pp.Sub)
			}
			return nil
		}
		kept := current[:0:0]
		for i, e := range current {
			if !slices.Contains(matched, i) {
				kept = append(kept, e)
			}
		}
		store(doc, attr, kept)
		return nil
	}
	var set map[string]any
	if pp.Sub != "" {
		set = map[string]any{pp.Sub: value}
	} else {
		list, err := asElements(attr, value)
		if err != nil || len(list) != 1 {
			return invalid("invalidValue", "%s with a filter takes one object", attr.name)
		}
		set = list[0]
	}
	if len(matched) == 0 {
		// "Add a work address" says what the element is, so it is made.
		seed, ok := seedOf(pp.Filter, attr)
		if !ok {
			return invalid("noTarget", "no element of %s matches the filter", attr.name)
		}
		maps.Copy(seed, set)
		store(doc, attr, append(current, seed))
		return nil
	}
	for _, i := range matched {
		maps.Copy(current[i], set)
	}
	return nil
}

// seedOf builds the element that a filter of equalities describes, such as
// type eq "work" and primary eq true. It fails for any other filter.
func seedOf(n Node, attr attrDef) (map[string]any, bool) {
	switch n := n.(type) {
	case Compare:
		sub, known := attr.subs[n.Path.Attr]
		if n.Op != "eq" || n.Path.Sub != "" || !known || !n.HasValue || n.Value == nil {
			return nil, false
		}
		if _, isNum := n.Value.(json.Number); isNum {
			return nil, false
		}
		return map[string]any{sub: n.Value}, true
	case And:
		l, lok := seedOf(n.L, attr)
		r, rok := seedOf(n.R, attr)
		if !lok || !rok {
			return nil, false
		}
		maps.Copy(l, r)
		return l, true
	}
	return nil, false
}

// matches evaluates a filter on one element of a multi-valued attribute. The
// names in the filter are those of its sub-attributes.
func matches(e map[string]any, n Node) (bool, error) {
	switch n := n.(type) {
	case And:
		l, err := matches(e, n.L)
		if err != nil || !l {
			return false, err
		}
		return matches(e, n.R)
	case Or:
		l, err := matches(e, n.L)
		if err != nil || l {
			return l, err
		}
		return matches(e, n.R)
	case Not:
		x, err := matches(e, n.X)
		return !x, err
	case Compare:
		return compareElement(e, n)
	}
	return false, invalid("invalidFilter", "a filter inside brackets compares sub-attributes")
}

func compareElement(e map[string]any, c Compare) (bool, error) {
	if c.Path.Sub != "" {
		return false, invalid("invalidFilter", "a filter inside brackets compares sub-attributes, not %s", c.Path)
	}
	var have any
	for k, v := range e {
		if strings.EqualFold(k, c.Path.Attr) {
			have = v
		}
	}
	if c.Op == "pr" {
		s, isString := have.(string)
		return have != nil && (!isString || s != ""), nil
	}
	if have == nil {
		return c.Op == "ne", nil
	}
	switch want := c.Value.(type) {
	case bool:
		b, isBool := have.(bool)
		if s, isString := have.(string); isString { // Entra writes booleans as text
			b, isBool = strings.EqualFold(s, "true"), strings.EqualFold(s, "true") || strings.EqualFold(s, "false")
		}
		if !isBool || c.Op != "eq" && c.Op != "ne" {
			return false, nil
		}
		return (b == want) == (c.Op == "eq"), nil
	case string:
		s, isString := have.(string)
		if !isString {
			return false, nil
		}
		a, b := strings.ToLower(s), strings.ToLower(want)
		switch c.Op {
		case "eq":
			return a == b, nil
		case "ne":
			return a != b, nil
		case "co":
			return strings.Contains(a, b), nil
		case "sw":
			return strings.HasPrefix(a, b), nil
		case "ew":
			return strings.HasSuffix(a, b), nil
		case "gt":
			return a > b, nil
		case "ge":
			return a >= b, nil
		case "lt":
			return a < b, nil
		case "le":
			return a <= b, nil
		}
	}
	return false, nil
}

func truncate(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// contains is true if every attribute of part is in e with the same value, so
// that {"value": "x"} names the element {"value": "x", "display": "X"}.
func contains(e, part map[string]any) bool {
	if len(part) == 0 {
		return false
	}
	for k, v := range part {
		if !reflect.DeepEqual(e[k], v) {
			return false
		}
	}
	return true
}
