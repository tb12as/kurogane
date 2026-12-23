package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tb12as/kurogane/internal/config"
)

func TestWebsiteChecks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		w.WriteHeader(201)
		_, _ = w.Write([]byte("ready" + strings.Repeat(".", 32768) + "late"))
	}))
	defer srv.Close()
	cfg := config.Collector{Redis: config.Redis{Enabled: "off"}, Websites: []config.Website{
		{Name: "ok", URL: srv.URL, Status: 201, Contains: "ready"},
		{Name: "status", URL: srv.URL},
		{Name: "size", URL: srv.URL, Status: 201, Contains: "late"},
		{Name: "redirect", URL: srv.URL + "/redirect", Status: 201},
	}}
	m := NewManager(cfg, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	go m.websites.loop(ctx)
	for {
		samples, _ := m.websites.Collect(ctx)
		if len(samples) > 0 {
			if len(samples) != 8 {
				t.Fatal(samples)
			}
			for i, s := range samples {
				if i%2 == 0 {
					if s.Metric != "website.latency_ms" || s.Value < 0 {
						t.Fatal(s)
					}
					continue
				}
				if s.Metric != "website.up" || (s.Value == 1) != (s.Labels["site"] == "ok") {
					t.Fatal(s)
				}
			}
			return
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(time.Millisecond)
	}
}
