package api_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tugrahq/tugra/internal/api"
)

const documentPath = "../../docs/openapi.json"

// TestOpenAPIDocumentIsCurrent fails if docs/openapi.json is not what the
// routes and body types produce. Run it with UPDATE_OPENAPI=1 to rewrite it.
func TestOpenAPIDocumentIsCurrent(t *testing.T) {
	want, err := api.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if os.Getenv("UPDATE_OPENAPI") == "1" {
		if err := os.WriteFile(filepath.FromSlash(documentPath), want, 0o644); err != nil { //nolint:gosec // a public document
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.FromSlash(documentPath))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("docs/openapi.json is out of date: run UPDATE_OPENAPI=1 go test ./internal/api -run OpenAPI")
	}
}

func TestOpenAPIDescribesEveryEndpoint(t *testing.T) {
	raw, err := api.OpenAPI()
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]struct {
			OperationID string                    `json:"operationId"`
			Security    []map[string][]string     `json:"security"`
			Permission  string                    `json:"x-tugra-permission"`
			Responses   map[string]map[string]any `json:"responses"`
		} `json:"paths"`
		Components struct {
			Schemas   map[string]any `json:"schemas"`
			Responses map[string]any `json:"responses"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	operations := 0
	for path, methods := range doc.Paths {
		for method, op := range methods {
			operations++
			if op.OperationID == "" || ids[op.OperationID] {
				t.Errorf("%s %s: operation id %q is missing or repeated", method, path, op.OperationID)
			}
			ids[op.OperationID] = true
			// The caller reads about itself with any management token.
			if len(op.Security) != 1 || !strings.HasPrefix(op.Permission, "tugra:") && path != "/me" {
				t.Errorf("%s %s: security %v permission %q", method, path, op.Security, op.Permission)
			}
			if op.Responses["401"] == nil || op.Responses["403"] == nil || op.Responses["500"] == nil {
				t.Errorf("%s %s: lacks the common errors", method, path)
			}
		}
	}
	// 31 endpoints at the time of writing; fewer means a route fell out of the document.
	if operations < 31 {
		t.Errorf("%d operations", operations)
	}
	// Every reference resolves.
	for _, ref := range strings.Split(string(raw), `"$ref": "`)[1:] {
		name := ref[:strings.Index(ref, `"`)]
		parts := strings.Split(strings.TrimPrefix(name, "#/components/"), "/")
		var found bool
		switch parts[0] {
		case "schemas":
			_, found = doc.Components.Schemas[parts[1]]
		case "responses":
			_, found = doc.Components.Responses[parts[1]]
		}
		if !found {
			t.Errorf("%s does not resolve", name)
		}
	}
}
