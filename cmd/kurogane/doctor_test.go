package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDoctor(t *testing.T) {
	for _, tt := range []struct {
		central, connected bool
		age, state         string
		ok                 bool
	}{
		{false, false, "01", "missing", true}, {false, false, "05", "ok", false},
		{true, false, "01", "ok", false}, {true, true, "01", "ok", true}, {true, true, "01", "failed", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/health":
				fmt.Fprintf(w, `{"ok":true,"central":%t}`, tt.central)
			case "/status":
				fmt.Fprintf(w, `{"time":"2026-01-01T00:%s:00Z","collected_at":"2026-01-01T00:00:00Z"}`, tt.age)
			case "/fleet/overview":
				fmt.Fprintf(w, `[{"connected":%t}]`, tt.connected)
			case "/backup/health":
				fmt.Fprintf(w, `{"state":%q}`, tt.state)
			default:
				http.NotFound(w, r)
			}
		}))
		checks, err := diagnose(&client{base: srv.URL, hc: srv.Client()})
		srv.Close()
		if (err == nil) != tt.ok || len(checks) != 4 {
			t.Error(tt, checks, err)
		}
	}
}
