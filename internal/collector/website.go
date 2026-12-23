package collector

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/tb12as/kurogane/internal/config"
)

type websiteCollector struct {
	sites  []config.Website
	latest atomic.Pointer[[]Sample]
}

func (w *websiteCollector) Collect(context.Context) ([]Sample, error) {
	if samples := w.latest.Load(); samples != nil {
		return *samples, nil
	}
	return nil, nil
}

func (w *websiteCollector) loop(ctx context.Context) {
	client := &http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 32 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		w.poll(ctx, client)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (w *websiteCollector) poll(ctx context.Context, client *http.Client) {
	samples := make([]Sample, 0, 2*len(w.sites))
	for _, site := range w.sites {
		if ctx.Err() != nil {
			return
		}
		labels := map[string]string{"site": site.Name}
		start := time.Now()
		up := 0.0
		if probe(ctx, client, site) {
			up = 1
		}
		samples = addL(samples, "website.latency_ms", labels, float64(time.Since(start))/float64(time.Millisecond))
		samples = addL(samples, "website.up", labels, up)
	}
	w.latest.Store(&samples)
}

func probe(ctx context.Context, client *http.Client, site config.Website) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, site.URL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	want := site.Status
	if want == 0 {
		want = http.StatusOK
	}
	if resp.StatusCode != want {
		return false
	}
	if site.Contains == "" {
		return true
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	return err == nil && bytes.Contains(body, []byte(site.Contains))
}
