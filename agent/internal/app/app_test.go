package app

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestUnion(t *testing.T) {
	if got := strings.Join(union([]string{"mail:read"}, []string{"mail:draft", "mail:read"}), " "); got != "mail:read mail:draft" {
		t.Fatal(got)
	}
}

func TestDeclarationsDropSchemaKeyword(t *testing.T) {
	d := declarations([]*mcp.Tool{{Name: "list_emails", InputSchema: map[string]any{"$schema": "x", "type": "object"}}})
	if m := d[0].ParametersJsonSchema.(map[string]any); m["$schema"] != nil || m["type"] != "object" {
		t.Fatal(m)
	}
}
