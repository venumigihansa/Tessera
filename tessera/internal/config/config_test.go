package config

import "testing"

func TestLoadIssuer(t *testing.T) {
	tests := []struct {
		issuer  string
		want    string
		wantErr bool
	}{
		{"", "http://localhost:8080", false},
		{"https://auth.example.com/", "https://auth.example.com", false},
		{"https://auth.example.com/tenant", "https://auth.example.com/tenant", false},
		{"ftp://auth.example.com", "", true},
		{"https://auth.example.com?x=1", "", true},
		{"https://auth.example.com#frag", "", true},
		{"not a url", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.issuer, func(t *testing.T) {
			t.Setenv("DATABASE_URL", "postgres://x")
			t.Setenv("TESSERA_ISSUER", tt.issuer)
			c, err := Load()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("want error, got issuer %q", c.Issuer)
				}
				return
			}
			if err != nil || c.Issuer != tt.want {
				t.Fatalf("got %q, %v; want %q", c.Issuer, err, tt.want)
			}
		})
	}
}

func TestLoadRequiresDatabaseURL(t *testing.T) {
	t.Setenv("DATABASE_URL", "")
	if _, err := Load(); err == nil {
		t.Fatal("want error without DATABASE_URL")
	}
}
