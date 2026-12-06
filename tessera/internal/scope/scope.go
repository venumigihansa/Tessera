// Package scope holds Tessera's scope vocabulary and set operations on
// space-separated OAuth scope lists.
package scope

import (
	"fmt"
	"slices"
	"strings"
)

// Supported are the permissions the MCP servers understand.
var Supported = []string{
	"mail:read", "mail:draft", "mail:send", "mail:send:external",
	"calendar:read", "calendar:write",
}

// Parse splits a space-separated scope string, dropping duplicates and
// keeping first-seen order.
func Parse(s string) []string {
	var out []string
	for _, f := range strings.Fields(s) {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// Join renders scopes as a space-separated string.
func Join(scopes []string) string { return strings.Join(scopes, " ") }

// Validate returns an error naming the first scope that is not Supported.
func Validate(scopes []string) error {
	for _, s := range scopes {
		if !slices.Contains(Supported, s) {
			return fmt.Errorf("unknown scope %q", s)
		}
	}
	return nil
}

// IsSubset reports whether every scope in sub is also in super.
func IsSubset(sub, super []string) bool {
	for _, s := range sub {
		if !slices.Contains(super, s) {
			return false
		}
	}
	return true
}

// Intersect returns the scopes present in both a and b, in a's order.
func Intersect(a, b []string) []string {
	out := []string{}
	for _, s := range a {
		if slices.Contains(b, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
