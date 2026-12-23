package api

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tb12as/kurogane/internal/config"
	"github.com/tb12as/kurogane/internal/db"
)

func TestPublicStatus(t *testing.T) {
	s := newStack(t)
	s.do("GET", "/status", "", nil, 404)
	s.srv.Cfg.Collector.Websites = []config.Website{
		{Name: "secret", URL: "https://secret.example.org", PublicName: "Public <site>"},
		{Name: "private", URL: "https://private.example.org"},
	}
	body := string(s.do("GET", "/status", "", nil, 200))
	if strings.Contains(body, "secret") || strings.Contains(body, "private") || !strings.Contains(body, "Public &lt;site&gt;") || !strings.Contains(body, "Unknown") {
		t.Fatal(body)
	}
	s.srv.Central = true
	s.do("GET", "/status", "", nil, 404)
}

func TestContainerList(t *testing.T) {
	s := newStack(t)
	const path = "/api/v1/containers"
	s.do("GET", path, s.read, nil, 404)
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/containers/json?all=1" {
			t.Error(r.Method, r.URL)
		}
		fmt.Fprint(w, `[{"Names":["/web"],"Image":"app","State":"running","Status":"Up (healthy)","Labels":{"secret":"hidden"}}]`)
	}))
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	defer srv.Close()
	s.srv.Cfg.Collector.DockerSocket = sock
	s.do("GET", path, "", nil, 401)
	body := s.do("GET", path+"?all=0", s.read, nil, 200)
	rows := decode[[]containerRow](t, body)
	if len(rows) != 1 || rows[0].Name != "web" || rows[0].Status != "Up (healthy)" || strings.Contains(string(body), "hidden") {
		t.Fatal(string(body))
	}
}

func TestRunbookAndSeries(t *testing.T) {
	s := newStack(t)
	const path = "/api/v1/alerts/rules/high_cpu"
	for _, bad := range []string{"http://example.org", "https://user:pass@example.org", "javascript:alert(1)"} {
		s.do("PUT", path, s.admin, map[string]string{"runbook": bad}, 400)
	}
	const url = "https://example.org/ops"
	s.do("PUT", path, s.admin, map[string]string{"runbook": url}, 200)
	rule := decode[db.AlertRule](t, s.do("PUT", path, s.admin, map[string]bool{"enabled": true}, 200))
	if rule.Runbook != url {
		t.Fatal(rule)
	}
	s.do("PUT", path, s.admin, map[string]string{"runbook": ""}, 200)
	if r, err := s.srv.DB.GetRule(t.Context(), "high_cpu"); err != nil || r.Runbook != "" {
		t.Fatal(r, err)
	}
	const windows = "/api/v1/alerts/silences"
	body := map[string]any{"tag": "prod", "for": "1h", "weeks": 3, "timezone": "UTC"}
	first := decode[db.Silence](t, s.do("POST", windows, s.admin, body, 200))
	if first.SeriesID == "" {
		t.Fatal(first)
	}
	body["replace_series"] = first.SeriesID
	body["weeks"] = 2
	body["starts_at"] = time.Now().Add(-24 * time.Hour)
	s.do("POST", windows, s.admin, body, 400)
	delete(body, "starts_at")
	next := decode[db.Silence](t, s.do("POST", windows, s.admin, body, 200))
	s.do("POST", windows, s.admin, body, 400)
	list := decode[[]db.Silence](t, s.do("GET", windows, s.read, nil, 200))
	if len(list) != 2 || list[0].SeriesID != next.SeriesID || next.SeriesID == first.SeriesID {
		t.Fatal(list)
	}
	cancel := windows + "/series/" + next.SeriesID
	s.do("DELETE", cancel, s.read, nil, 403)
	s.do("DELETE", cancel, s.admin, nil, 200)
	if len(decode[[]db.Silence](t, s.do("GET", windows, s.read, nil, 200))) != 0 {
		t.Fatal("windows remain")
	}
}
