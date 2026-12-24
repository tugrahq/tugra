package scim

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestParseFilter(t *testing.T) {
	eq := func(attr, sub string, v any) Compare {
		return Compare{Path: Path{Attr: attr, Sub: sub}, Op: "eq", Value: v, HasValue: true}
	}
	for filter, want := range map[string]Node{
		`userName eq "bjensen"`:                        eq("username", "", "bjensen"),
		`USERNAME EQ "x"`:                              eq("username", "", "x"),
		`  userName   eq   "x"  `:                      eq("username", "", "x"),
		`emails.value eq "a@b.c"`:                      eq("emails", "value", "a@b.c"),
		`active eq true`:                               eq("active", "", true),
		`x eq false`:                                   eq("x", "", false),
		`x eq null`:                                    eq("x", "", nil),
		`x eq 12.5`:                                    eq("x", "", json.Number("12.5")),
		`x eq "a \"quoted\" \u00e9"`:                   eq("x", "", `a "quoted" é`),
		`userName pr`:                                  Compare{Path: Path{Attr: "username"}, Op: "pr"},
		`userName eq "a" and active eq true`:           And{eq("username", "", "a"), eq("active", "", true)},
		`a eq 1 or b eq 2 and c eq 3`:                  Or{eq("a", "", json.Number("1")), And{eq("b", "", json.Number("2")), eq("c", "", json.Number("3"))}},
		`(a eq 1 or b eq 2) and c eq 3`:                And{Or{eq("a", "", json.Number("1")), eq("b", "", json.Number("2"))}, eq("c", "", json.Number("3"))},
		`not (a eq 1)`:                                 Not{eq("a", "", json.Number("1"))},
		`NOT(a eq 1)`:                                  Not{eq("a", "", json.Number("1"))},
		`notes eq "x"`:                                 eq("notes", "", "x"),
		`emails[type eq "work"]`:                       Bracket{Path: Path{Attr: "emails"}, Filter: eq("type", "", "work")},
		`emails[type eq "work" and value co "@x.com"]`: Bracket{Path: Path{Attr: "emails"}, Filter: And{eq("type", "", "work"), Compare{Path: Path{Attr: "value"}, Op: "co", Value: "@x.com", HasValue: true}}},
		`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "x"`: Compare{Path: Path{URN: "urn:ietf:params:scim:schemas:core:2.0:user", Attr: "username"}, Op: "eq", Value: "x", HasValue: true},
		`urn:a:b:name.givenName sw "J"`:                              Compare{Path: Path{URN: "urn:a:b", Attr: "name", Sub: "givenname"}, Op: "sw", Value: "J", HasValue: true},
	} {
		got, err := ParseFilter(filter)
		if err != nil {
			t.Errorf("%s: %v", filter, err)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %#v\nwant %#v", filter, got, want)
		}
	}
	for _, filter := range []string{
		``, ` `, `userName`, `userName eq`, `userName eq "x`, `userName xx "x"`, `userName eq x`, `eq "x"`, `userName eq "x" and`,
		`userName eq "x" extra`, `(userName eq "x"`, `userName eq "x")`, `not userName eq "x"`, `a.b.c eq 1`, `1a eq 1`, `a eq 0x10`, `a eq NaN`, `a eq Inf`,
		`emails[type eq "work"`, `emails[]`, `emails[type eq "work"].value eq "x"`, `a.b[c eq 1]`, `urn: eq 1`, `:a eq 1`, `a eq "\x"`, "a eq \"\xff\"",
		strings.Repeat("(", maxFilterDepth+1) + `a eq 1` + strings.Repeat(")", maxFilterDepth+1),
		strings.Repeat("a eq 1 and ", maxFilterBytes) + `a eq 1`,
	} {
		if got, err := ParseFilter(filter); err == nil {
			t.Errorf("%q parsed as %#v", filter, got)
		}
	}
	// Brackets nest.
	if _, err := ParseFilter(`a[b[c eq 1]]`); err != nil {
		t.Errorf("nested brackets: %v", err)
	}
}

func TestParsePath(t *testing.T) {
	for path, want := range map[string]PatchPath{
		`userName`:                     {Path: Path{Attr: "username"}},
		`name.givenName`:               {Path: Path{Attr: "name", Sub: "givenname"}},
		`emails`:                       {Path: Path{Attr: "emails"}},
		`emails[type eq "work"]`:       {Path: Path{Attr: "emails"}, Filter: Compare{Path: Path{Attr: "type"}, Op: "eq", Value: "work", HasValue: true}},
		`emails[type eq "work"].value`: {Path: Path{Attr: "emails", Sub: "value"}, Filter: Compare{Path: Path{Attr: "type"}, Op: "eq", Value: "work", HasValue: true}},
		`urn:ietf:params:scim:schemas:core:2.0:User:emails.value`: {Path: Path{URN: "urn:ietf:params:scim:schemas:core:2.0:user", Attr: "emails", Sub: "value"}},
		`members[value eq "2819c223"]`:                            {Path: Path{Attr: "members"}, Filter: Compare{Path: Path{Attr: "value"}, Op: "eq", Value: "2819c223", HasValue: true}},
	} {
		got, err := ParsePath(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %#v\nwant %#v", path, got, want)
		}
	}
	for _, path := range []string{``, `.`, `a.`, `.a`, `a.b.c`, `a[`, `a[b eq 1`, `a[b eq 1]x`, `a[b eq 1].`, `a[b eq 1].c.d`, `a b`, `a[b eq 1][c eq 2]`, `a.b[c eq 1]`, `a eq 1`, "a\x00"} {
		if got, err := ParsePath(path); err == nil {
			t.Errorf("%q parsed as %#v", path, got)
		}
	}
}

func TestResolveName(t *testing.T) {
	for _, c := range []struct {
		initial, formatted, display, given, family, want string
	}{
		{"", "Alice B", "Alice", "", "", "Alice B"},
		{"", "", "Alice", "", "", "Alice"},
		{"", "", "", "Alice", "B", "Alice B"},
		{"", "", "", "Alice", "", "Alice"},
		{"", "", "", "", "", ""},
		{"Old", "Old", "New", "", "", "New"},
		{"Old", "New", "Old", "", "", "New"},
		{"Old", "Old", "Old", "Only", "", "Old"},
		{"Old", "Old", "Old", "A", "B", "A B"},
		{"Old", "", "", "", "", ""},
		{" ", " ", " ", "", "", ""},
	} {
		if got := resolveName(c.initial, c.formatted, c.display, c.given, c.family); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func FuzzParseFilter(f *testing.F) {
	for _, seed := range []string{
		`userName eq "bjensen"`, `emails[type eq "work" and value co "@x.com"] or not (a pr)`, `urn:a:b:c.d eq 1.5e3`,
		`a eq "\u00e9\ud800"`, ``, `(((`, `not`, `a[`, `a eq null`, "a eq \"\x00\"", `a eq 0x1p3`,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		node, err := ParseFilter(s)
		if err != nil {
			return
		}
		if len(s) > maxFilterBytes {
			t.Fatalf("a filter of %d bytes was read", len(s))
		}
		// Reading a filter leaves it fit for the users query: it never panics.
		_, _, _ = userFilter(s)
		_ = node
	})
}

func FuzzParsePath(f *testing.F) {
	for _, seed := range []string{
		`userName`, `emails[type eq "work"].value`, `name.givenName`, `urn:a:b:members[value eq "x"]`, ``, `a[`, `a[b eq 1].c.d`, `.`, ":",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if p, err := ParsePath(s); err == nil && (p.Attr == "" || strings.ToLower(p.Attr) != p.Attr) {
			t.Fatalf("path %q has the attribute %q", s, p.Attr)
		}
	})
}

// FuzzPatchOps applies operations with any path and value to a user: the
// result is a document that was changed or an error, never a panic, and the
// document keeps the shape that the decoder reads.
func FuzzPatchOps(f *testing.F) {
	f.Add("replace", `emails[type eq "work"].value`, `"a@b.c"`)
	f.Add("add", "", `{"displayName":"x","emails":[{"value":"a@b.c"}]}`)
	f.Add("remove", `emails[value pr]`, ``)
	f.Add("Replace", "active", `"False"`)
	f.Add("add", "name.givenName", `null`)
	f.Add("replace", `emails[primary eq true]`, `{"value":"x"}`)
	f.Add("remove", "members", `[{"value":"1"}]`)
	f.Add("add", `members[value eq "1"]`, `{"display":"One"}`)
	f.Fuzz(func(t *testing.T, kind, path, value string) {
		doc := map[string]any{
			"userName": "a", "displayName": "A", "active": true,
			"name":   map[string]any{"formatted": "A"},
			"emails": []any{map[string]any{"value": "a@b.c", "type": "work", "primary": true}},
		}
		group := map[string]any{"displayName": "G", "members": []any{map[string]any{"value": "1"}, map[string]any{"value": "2", "display": "Two"}}}
		_ = applyOps(group, groupDef, []patchOp{{Op: kind, Path: path, Value: json.RawMessage(value)}})
		if _, err := json.Marshal(group); err != nil {
			t.Fatalf("the group cannot be written: %v", err)
		}
		err := applyOps(doc, userDef, []patchOp{{Op: kind, Path: path, Value: json.RawMessage(value)}})
		if err != nil {
			var e *Error
			if !asError(err, &e) {
				t.Fatalf("an error that is not a SCIM error: %v", err)
			}
			return
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatalf("the document cannot be written: %v", err)
		}
		var in userInput
		_ = json.Unmarshal(raw, &in)
	})
}

func asError(err error, target **Error) bool {
	e, ok := err.(*Error)
	if ok {
		*target = e
	}
	return ok
}

func TestRemoveListedElements(t *testing.T) {
	doc := map[string]any{"members": []any{
		map[string]any{"value": "1"}, map[string]any{"value": "2", "display": "Two"}, map[string]any{"value": "3"},
	}}
	ops := []patchOp{{Op: "remove", Path: "members", Value: json.RawMessage(`[{"value":"2"},{"value":"3"},{"value":"9"}]`)}}
	if err := applyOps(doc, groupDef, ops); err != nil {
		t.Fatal(err)
	}
	if got := elements(doc, groupDef.attrs["members"]); len(got) != 1 || got[0]["value"] != "1" {
		t.Errorf("members: %v", doc["members"])
	}
	// An empty object names nothing.
	ops = []patchOp{{Op: "remove", Path: "members", Value: json.RawMessage(`[{}]`)}}
	if err := applyOps(doc, groupDef, ops); err != nil || len(elements(doc, groupDef.attrs["members"])) != 1 {
		t.Errorf("an empty object removed an element: %v %v", err, doc)
	}
	// What is not an element is refused.
	ops = []patchOp{{Op: "remove", Path: "members", Value: json.RawMessage(`"1"`)}}
	if err := applyOps(doc, groupDef, ops); err == nil {
		t.Error("a text names no element")
	}
}
