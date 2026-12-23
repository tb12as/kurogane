package api

import (
	"context"
	"encoding/json"
	"html/template"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tb12as/kurogane/internal/collector"
)

var statusPage = sync.OnceValue(func() *template.Template {
	return template.Must(template.New("status").Parse(`<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Service status</title><style>body{font:1rem system-ui;max-width:40rem;margin:3rem auto;padding:0 1rem}li{display:flex;justify-content:space-between;gap:1rem;padding:1rem 0;border-bottom:1px solid #bbb;overflow-wrap:anywhere}ul{padding:0}</style>
<h1>Service status</h1><ul>{{range .}}<li>{{.Name}} <strong>{{.State}}</strong></li>{{end}}</ul></html>`))
})

func (s *Server) publicStatus(w http.ResponseWriter, r *http.Request) {
	var snap *collector.Snapshot
	if s.Metrics != nil {
		snap = s.Metrics.Latest()
	}
	type service struct{ Name, State string }
	var rows []service
	for _, site := range s.Cfg.Collector.Websites {
		if s.Central || site.PublicName == "" {
			continue
		}
		state := "Unknown"
		if snap != nil && time.Since(snap.TS) <= 2*time.Minute {
			if up, ok := snap.Value("website.up", map[string]string{"site": site.Name}); ok {
				state = "Down"
				if up == 1 {
					state = "Operational"
				}
			}
		}
		rows = append(rows, service{site.PublicName, state})
	}
	if len(rows) == 0 {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = statusPage().Execute(w, rows)
}

type containerRow struct {
	Name   string `json:"name"`
	Image  string `json:"image"`
	State  string `json:"state"`
	Status string `json:"status"`
}

func (s *Server) containers(r *http.Request) (any, error) {
	socket := s.Cfg.Collector.DockerSocket
	if s.Central || socket == "" {
		return nil, Errf(404, "Docker monitoring is off")
	}
	client := &http.Client{
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://docker/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, Errf(502, "cannot reach the Docker socket")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, Errf(502, "Docker returned HTTP %d", res.StatusCode)
	}
	const limit = 2 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	var items []struct {
		Names                []string
		Image, State, Status string
	}
	if err != nil || len(data) > limit || json.Unmarshal(data, &items) != nil {
		return nil, Errf(502, "invalid Docker response or more than 2 MiB")
	}
	rows := make([]containerRow, 0, len(items))
	for _, item := range items {
		if len(item.Names) > 0 {
			rows = append(rows, containerRow{strings.TrimPrefix(item.Names[0], "/"), item.Image, item.State, item.Status})
		}
	}
	return rows, nil
}
