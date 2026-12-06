package clients

import "testing"

func TestValidateRedirectURIs(t *testing.T) {
	good := []string{
		"https://app.example.com/callback",
		"http://127.0.0.1:9999/callback",
		"http://localhost:3000/callback",
		"http://[::1]:8080/cb",
	}
	bad := []string{
		"http://app.example.com/callback", // http only for loopback
		"https://app.example.com/cb#frag", // no fragments
		"/relative/callback",
		"javascript:alert(1)",
		"custom-scheme://cb",
		"",
	}
	for _, u := range good {
		c := Client{ID: "c", Name: "n", RedirectURIs: []string{u}, AllowedScopes: []string{"mail:read"}}
		if err := c.Validate(); err != nil {
			t.Errorf("%q rejected: %v", u, err)
		}
	}
	for _, u := range bad {
		c := Client{ID: "c", Name: "n", RedirectURIs: []string{u}, AllowedScopes: []string{"mail:read"}}
		if err := c.Validate(); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestHasRedirectURIIsExact(t *testing.T) {
	c := Client{RedirectURIs: []string{"http://127.0.0.1:9999/callback"}}
	for _, u := range []string{
		"http://127.0.0.1:9999/callback/",
		"http://127.0.0.1:9999/callback?x=1",
		"http://127.0.0.1:9999/CALLBACK",
		"http://127.0.0.1:9998/callback",
		"http://127.0.0.1:9999/callbackevil",
	} {
		if c.HasRedirectURI(u) {
			t.Errorf("%q matched; only exact matches are allowed", u)
		}
	}
	if !c.HasRedirectURI("http://127.0.0.1:9999/callback") {
		t.Fatal("exact URI not matched")
	}
}

func TestValidateScopes(t *testing.T) {
	c := Client{ID: "c", Name: "n", RedirectURIs: []string{"https://a.example/cb"}, AllowedScopes: []string{"root"}}
	if c.Validate() == nil {
		t.Fatal("unknown scope accepted")
	}
}
