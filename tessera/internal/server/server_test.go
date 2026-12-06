package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/tessera-agent-id/tessera/tessera/internal/keys"
)

type fakeDB struct{ err error }

func (f fakeDB) Ping(context.Context) error { return f.err }

const testIssuer = "http://tessera.test"

func newTestServer(db Pinger) *Server {
	k, err := keys.Generate()
	if err != nil {
		panic(err)
	}
	return New(Options{
		DB:     db,
		Keys:   keys.NewSet(k),
		Issuer: testIssuer,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
}

func TestRoutes(t *testing.T) {
	tests := []struct {
		name   string
		db     Pinger
		method string
		path   string
		want   int
	}{
		{"healthz ok", fakeDB{}, http.MethodGet, "/healthz", http.StatusOK},
		{"healthz ignores db", fakeDB{errors.New("down")}, http.MethodGet, "/healthz", http.StatusOK},
		{"readyz db up", fakeDB{}, http.MethodGet, "/readyz", http.StatusOK},
		{"readyz db down", fakeDB{errors.New("down")}, http.MethodGet, "/readyz", http.StatusServiceUnavailable},
		{"healthz wrong method", fakeDB{}, http.MethodPost, "/healthz", http.StatusMethodNotAllowed},
		{"unknown path", fakeDB{}, http.MethodGet, "/nope", http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			newTestServer(tt.db).ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.want {
				t.Fatalf("%s %s: got %d, want %d", tt.method, tt.path, rec.Code, tt.want)
			}
		})
	}
}
