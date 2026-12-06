package scope

import (
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	got := Parse("  mail:read mail:send  mail:read ")
	if !slices.Equal(got, []string{"mail:read", "mail:send"}) {
		t.Fatalf("Parse = %q", got)
	}
	if len(Parse("")) != 0 {
		t.Fatal("empty string must parse to no scopes")
	}
}

func TestValidate(t *testing.T) {
	if err := Validate([]string{"mail:read", "mail:send:external"}); err != nil {
		t.Fatal(err)
	}
	if err := Validate([]string{"mail:read", "admin"}); err == nil {
		t.Fatal("want error for unknown scope")
	}
}

func TestIsSubset(t *testing.T) {
	ceiling := []string{"mail:read", "mail:draft"}
	tests := []struct {
		sub  []string
		want bool
	}{
		{nil, true},
		{[]string{"mail:read"}, true},
		{[]string{"mail:read", "mail:draft"}, true},
		{[]string{"mail:send"}, false},
		{[]string{"mail:read", "mail:send"}, false},
		{[]string{"mail"}, false}, // prefixes are not matches
	}
	for _, tt := range tests {
		if got := IsSubset(tt.sub, ceiling); got != tt.want {
			t.Errorf("IsSubset(%q) = %v, want %v", tt.sub, got, tt.want)
		}
	}
}

func TestIntersect(t *testing.T) {
	got := Intersect([]string{"mail:send", "mail:read", "mail:draft"}, []string{"mail:read", "mail:send"})
	if !slices.Equal(got, []string{"mail:send", "mail:read"}) {
		t.Fatalf("Intersect = %q", got)
	}
	if got := Intersect([]string{"mail:read"}, nil); got == nil || len(got) != 0 {
		t.Fatalf("disjoint intersect must be empty, non-nil: %#v", got)
	}
}
