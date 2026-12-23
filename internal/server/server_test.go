package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tb12as/kurogane/internal/agentlink"
	"github.com/tb12as/kurogane/internal/alert"
	"github.com/tb12as/kurogane/internal/api"
	"github.com/tb12as/kurogane/internal/auth"
	"github.com/tb12as/kurogane/internal/collector"
	"github.com/tb12as/kurogane/internal/config"
	"github.com/tb12as/kurogane/internal/db"
	"github.com/tb12as/kurogane/internal/metricsdb"
	"github.com/tb12as/kurogane/internal/notify"
	"github.com/tb12as/kurogane/internal/pb"
	"github.com/tb12as/kurogane/internal/secret"
	"github.com/tb12as/kurogane/internal/sites"
	"github.com/tb12as/kurogane/internal/store"
	"github.com/tb12as/kurogane/internal/webconf"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// set once, before any link goroutine reads them
func init() { agentlink.HeartbeatEvery, agentlink.UnreachableAfter = 50*time.Millisecond, 0 }

func TestFleetSilence(t *testing.T) {
	e := setup(t)
	ctx := t.Context()
	srv := db.Server{ID: "s1", Name: "test", Tags: []string{"prod"}}
	if err := e.c.DB.UpsertServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.API.Alerts.Silence(ctx, db.Silence{Matcher: db.Matcher{Tag: "prod", Rule: "high_cpu"}, EndsAt: time.Now().Add(time.Hour)}, 2, "UTC"); err != nil {
		t.Fatal(err)
	}
	e.c.route(ctx, srv.ID, db.AlertEvent{RuleID: "high_cpu", Severity: "warning", State: "firing"})
	e.c.route(ctx, srv.ID, db.AlertEvent{RuleID: "disk_full", Severity: "warning", State: "firing"})
	eventually(t, "unmuted alert", func() bool { return len(e.n.states()) > 0 })
	if got := e.n.states(); len(got) != 1 || got[0] != "disk_full:firing" { // the queue keeps the order
		t.Fatalf("muted notification was routed: %v", got)
	}
}

func TestFleetMetricsSummary(t *testing.T) {
	e := setup(t)
	if err := e.c.DB.UpsertServer(t.Context(), db.Server{ID: "s1", Name: "web-01", Status: "online"}); err != nil {
		t.Fatal(err)
	}
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if !strings.Contains(q.Get("query"), `server="web-01"`) || !strings.Contains(q.Get("query"), "count_over_time") ||
			q.Get("start") != q.Get("end") {
			t.Errorf("unexpected query: %v", q)
		}
		io.WriteString(w, `{"status":"success","data":{"result":[
			{"metric":{"__name__":"redis.hit_ratio","instance":"cache","rollup":"count_over_time"},"values":[[10,"4"]]},
			{"metric":{"__name__":"redis.hit_ratio","instance":"cache","rollup":"avg_over_time"},"values":[[10,"0"]]}
		]}}`)
	}))
	defer vm.Close()
	e.c.VM = metricsdb.New(vm.URL)
	r := httptest.NewRequest("GET", "/servers/s1/metrics/summary?days=30", nil)
	r.SetPathValue("id", "s1")
	v, err := e.c.metricsSummary(r)
	if err != nil {
		t.Fatal(err)
	}
	rows := v.([]store.Average)
	if len(rows) != 1 || rows[0] != (store.Average{Metric: "redis.hit_ratio", Instance: "cache", Minutes: 4}) {
		t.Fatalf("unexpected summary: %+v", rows)
	}
}

type fakeVM struct {
	mu   sync.Mutex
	body strings.Builder
}

type fakeNotifier struct {
	mu    sync.Mutex
	got   []notify.Alert
	fails int // sends to refuse first
}

func (f *fakeNotifier) Send(_ context.Context, a notify.Alert) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fails > 0 {
		f.fails--
		return errors.New("unreachable")
	}
	f.got = append(f.got, a)
	return nil
}

func (f *fakeNotifier) states() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, a := range f.got {
		out = append(out, a.Rule+":"+a.State)
	}
	return out
}

type env struct {
	c    *Central
	addr string
	vm   *fakeVM
	n    *fakeNotifier
}

func setup(t *testing.T) *env {
	t.Helper()
	e := &env{vm: &fakeVM{}, n: &fakeNotifier{}}
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		e.vm.mu.Lock()
		e.vm.body.Write(b)
		e.vm.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(vm.Close)
	dir := t.TempDir()
	cfg := &config.Config{ServerName: "central", DataDir: dir, SecretKey: filepath.Join(dir, "secret.key")}
	cfg.Server.VM.URL = vm.URL
	cfg.Server.OfflineAfter = 2 * time.Minute
	cfg.Alerts.Channels = []config.Channel{{Name: "ops", Type: "slack"}}
	c, err := New(cfg, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.NewNotifier = func(config.Channel, *secret.Box) (notify.Notifier, error) { return e.n, nil }
	if err := c.API.Alerts.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	go c.API.Alerts.Run(t.Context())
	g, err := c.GRPC()
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go g.Serve(lis)
	t.Cleanup(g.Stop)
	e.c, e.addr = c, lis.Addr().String()
	return e
}

func agentLink(t *testing.T, addr, token string) *agentlink.Link {
	dir := t.TempDir()
	cfg := &config.Config{ServerName: "web-01", Tags: []string{"prod"}, DataDir: dir}
	cfg.Central.Addr, cfg.Central.EnrollmentToken = addr, token
	adb, err := db.Open(filepath.Join(dir, "sk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { adb.Close() })
	return &agentlink.Link{Cfg: cfg, DB: adb, Version: "1.0"}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out waiting for " + what)
}

func TestEnrollmentTokenOneTimeAndExpiry(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	tok, _, err := e.c.CreateEnrollToken(ctx, "web-01", "admin")
	if err != nil {
		t.Fatal(err)
	}
	l := agentLink(t, e.addr, tok)
	if err := l.Enroll(ctx); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"client.key", "client.crt", "ca.crt"} {
		st, err := os.Stat(filepath.Join(l.Cfg.DataDir, "central", f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, err, st)
		}
	}
	srv, err := e.c.DB.GetServerByName(ctx, "web-01")
	if err != nil || srv.CertFingerprint == "" {
		t.Fatal(srv, err)
	}
	// a token without a name must not take over an enrolled server
	free, _, _ := e.c.CreateEnrollToken(ctx, "", "admin")
	if err := agentLink(t, e.addr, free).Enroll(ctx); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("name takeover: %v", err)
	}
	if again, err := e.c.DB.GetServerByName(ctx, "web-01"); err != nil || again.CertFingerprint != srv.CertFingerprint {
		t.Fatal("certificate replaced", err)
	}
	bound, _, _ := e.c.CreateEnrollToken(ctx, "web-01", "admin")
	if err := agentLink(t, e.addr, bound).Enroll(ctx); err != nil {
		t.Fatalf("a token for this name must replace it: %v", err)
	}
	if err := agentLink(t, e.addr, tok).Enroll(ctx); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("token reuse: %v", err)
	}

	// expired token
	if err := e.c.DB.CreateEnrollToken(ctx, db.EnrollToken{Hash: auth.HashToken("old"), CreatedBy: "x",
		CreatedAt: time.Now().Add(-2 * time.Hour), ExpiresAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	err = agentLink(t, e.addr, "old."+e.c.CA.Pin()).Enroll(ctx)
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired token: %v", err)
	}
	// wrong CA pin: the agent refuses to talk to an impostor
	tok2, _, _ := e.c.CreateEnrollToken(ctx, "web-02", "admin")
	sec, _, _ := strings.Cut(tok2, ".")
	if err := agentLink(t, e.addr, sec+"."+strings.Repeat("0", 64)).Enroll(ctx); err == nil {
		t.Fatal("wrong pin accepted")
	}
}

func TestMTLSRejectsForeignAndMissingCert(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rogue, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	certPEM, _, err := rogue.SignClient(&k.PublicKey, "evil")
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := marshalKey(k)
	cert, err := tls.X509KeyPair(certPEM, kd)
	if err != nil {
		t.Fatal(err)
	}
	for name, certs := range map[string][]tls.Certificate{"foreign": {cert}, "none": nil} {
		tc := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: ServerName, RootCAs: e.c.CA.Pool, Certificates: certs}
		conn, err := grpc.NewClient(e.addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
		if err != nil {
			t.Fatal(err)
		}
		st, err := pb.NewFleetClient(conn).Connect(ctx)
		if err == nil {
			_, err = st.Recv()
		}
		conn.Close()
		if err == nil {
			t.Fatalf("%s cert: stream accepted", name)
		}
	}
	if len(e.c.sessions) != 0 {
		t.Fatal("session opened")
	}
}

func TestAgentRoundTrip(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tok, _, _ := e.c.CreateEnrollToken(ctx, "web-01", "admin")
	l := agentLink(t, e.addr, tok)
	added := make(chan string, 1)
	l.AddKey = func(_ context.Context, user, pub, label string, _ time.Time) (db.SSHKey, error) {
		added <- user + "|" + label
		return db.SSHKey{Fingerprint: "SHA256:abc", User: user, Type: "ssh-ed25519", PublicKey: pub}, nil
	}
	var siteMu sync.Mutex
	days := 9.5
	inv := sites.Inventory{
		Servers: []sites.WebServer{{Kind: "nginx", Unit: "nginx", Version: "1.24.0", Active: true, ConfigOK: true}},
		Sites: []sites.Site{
			{ID: "nginx:/etc/nginx/sites-enabled/shop#0", Kind: "nginx", Name: "shop.example.org",
				Names: []string{"shop.example.org", "www.shop.example.org"}, Enabled: true, Toggle: "link",
				Listen: []webconf.Listen{{Port: 443, TLS: true}, {Addr: "::", Port: 443, TLS: true}}, CertDays: &days},
			{ID: "nginx:/etc/nginx/nginx.conf#0", Kind: "nginx", Name: "status.local", Names: []string{"status.local"},
				Enabled: true, NoToggle: "defined in nginx.conf", Listen: []webconf.Listen{{Port: 8081}}},
		}}
	l.Sites = func() sites.Inventory { siteMu.Lock(); defer siteMu.Unlock(); return inv }
	applied := make(chan string, 1)
	l.ApplySite = func(_ context.Context, id string, enabled bool) (db.SiteChange, error) {
		siteMu.Lock()
		inv.Sites[0].Enabled = enabled
		siteMu.Unlock()
		applied <- id
		return db.SiteChange{ID: "c1", SiteID: id, Status: "applied"}, nil
	}
	go l.Run(ctx)

	var srv db.Server
	eventually(t, "hello", func() bool {
		srv, _ = e.c.DB.GetServerByName(ctx, "web-01")
		return srv.Status == "online" && srv.AgentVersion == "1.0" && e.c.Connected(srv.ID)
	})

	l.OnSnapshot(&collector.Snapshot{TS: time.UnixMilli(1700000000000), Samples: []collector.Sample{
		{Metric: "cpu.total_pct", Value: 42.5},
		{Metric: "disk.used_pct", Labels: map[string]string{"mount": "/"}, Value: 70},
		{Metric: "cert.days_left", Labels: map[string]string{"name": "a.example"}, Value: 40},
		{Metric: "cert.days_left", Labels: map[string]string{"name": "b.example"}, Value: 12.5},
		{Metric: "redis.up", Labels: map[string]string{"instance": "redis"}, Value: 1},
		{Metric: "redis.up", Labels: map[string]string{"instance": "redis-cache"}, Value: 0},
	}})
	eventually(t, "samples in VM", func() bool {
		e.c.Flush(ctx)
		e.vm.mu.Lock()
		defer e.vm.mu.Unlock()
		b := e.vm.body.String()
		return strings.Contains(b, `cpu.total_pct{server="web-01"} 42.5 1700000000000`) &&
			strings.Contains(b, `disk.used_pct{mount="/",server="web-01"} 70 1700000000000`)
	})
	e.c.mu.Lock()
	ov := e.c.latest[srv.ID]
	e.c.mu.Unlock()
	if ov["cert_days"] != 12.5 || ov["disk"] != 70 || ov["redis_total"] != 2 || ov["redis_up"] != 1 {
		t.Fatalf("overview latest = %v", ov)
	}

	// the site inventory arrives on connect; search finds it by any name
	fleet := func(q string) FleetSites {
		v, err := e.c.fleetSites(httptest.NewRequest("GET", "/api/v1/fleet/sites?"+q, nil))
		if err != nil {
			t.Fatal(err)
		}
		return v.(FleetSites)
	}
	eventually(t, "fleet sites", func() bool { return len(fleet("").Sites) == 2 })
	fs := fleet("q=WWW.shop&server=web-01")
	if len(fs.Sites) != 1 || fs.Sites[0].ServerName != "web-01" || !fs.Sites[0].TLS || len(fs.Sites[0].Ports) != 1 ||
		fs.Sites[0].CertDays == nil || *fs.Sites[0].CertDays != 9.5 || len(fs.Servers) != 1 || fs.Servers[0].Version != "1.24.0" {
		t.Fatalf("fleet sites = %+v", fs)
	}
	if len(fleet("server=other").Sites) != 0 {
		t.Fatal("server filter ignored")
	}
	apply := func(body string) (any, error) {
		return e.c.fleetSiteApply(httptest.NewRequest("POST", "/api/v1/fleet/sites/apply", strings.NewReader(body)))
	}
	for body, code := range map[string]int{
		`{"server":"nope","id":"x","enabled":false}`:                                      404,
		`{"server":"web-01","id":"x","enabled":false}`:                                    404,
		`{"server":"web-01","id":"nginx:/etc/nginx/nginx.conf#0","enabled":false}`:        409,
		`{"server":"web-01","id":"nginx:/etc/nginx/sites-enabled/shop#0","enabled":true}`: 409,
	} {
		_, err := apply(body)
		var he *api.HTTPError
		if !errors.As(err, &he) || he.Code != code {
			t.Errorf("%s: want %d, got %v", body, code, err)
		}
	}
	sop, err := apply(`{"server":"web-01","id":"nginx:/etc/nginx/sites-enabled/shop#0","enabled":false}`)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-applied:
		if id != "nginx:/etc/nginx/sites-enabled/shop#0" {
			t.Fatal(id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("SetSite op not delivered")
	}
	eventually(t, "site op result and new inventory", func() bool {
		ops, _ := e.c.DB.ListOps(ctx, 10)
		s := fleet("q=shop").Sites
		return len(ops) == 1 && ops[0].ID == sop.(db.FleetOp).ID && ops[0].Status == "done" && len(s) == 1 && !s[0].Enabled
	})

	o := addKeyOp{User: "deploy", PublicKey: "ssh-ed25519 AAAA", Label: "budi"}
	op, err := e.c.Enqueue(ctx, srv.ID, "add_key", o)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-added:
		if got != "deploy|budi" {
			t.Fatal(got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("AddKey op not delivered")
	}
	eventually(t, "op result", func() bool {
		ops, _ := e.c.DB.ListOps(ctx, 10)
		for _, o := range ops {
			if o.ID == op.ID {
				return o.Status == "done"
			}
		}
		return false
	})
	if keys, _ := e.c.DB.FindKeys(ctx, "SHA256:abc"); len(keys) != 1 || keys[0].ServerID != srv.ID {
		t.Fatalf("central inventory: %+v", keys)
	}

	// agent audit and alert events are stored under the server id
	l.ForwardAudit(db.AuditEntry{Actor: "root", Action: "ssh.key.add", Target: "deploy"})
	eventually(t, "audit", func() bool {
		a, _ := e.c.DB.ListAudit(ctx, db.AuditFilter{Action: "ssh.key.add"})
		return len(a) == 1 && a[0].ServerID == srv.ID
	})
	ev := db.AlertEvent{ID: "e1", RuleID: "high_cpu", Fingerprint: "high_cpu", State: "firing", Severity: "warning",
		Summary: "CPU 95%", StartedAt: time.Now().Add(-25 * time.Hour)}
	_ = l.DB.SaveEvent(ctx, ev)
	l.PollOnce(ctx)
	l.PollOnce(ctx) // unchanged: not re-sent
	eventually(t, "alert routed", func() bool { return len(e.n.states()) == 1 })
	got, err := e.c.DB.GetEvent(ctx, srv.ID+":e1")
	if err != nil || got.ServerID != srv.ID {
		t.Fatal(got, err)
	}
	ev.Severity = "critical"
	if err := l.DB.SaveEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}
	l.PollOnce(ctx)
	eventually(t, "escalation", func() bool {
		e.n.mu.Lock()
		defer e.n.mu.Unlock()
		return len(e.n.got) == 2 && e.n.got[1].Severity == "critical"
	})
	ev.State, ev.ResolvedAt = "resolved", time.Now()
	if err := l.DB.SaveEvent(ctx, ev); err != nil {
		t.Fatal(err)
	}
	l.PollOnce(ctx)
	eventually(t, "resolution after 25 hours", func() bool {
		states := e.n.states()
		return len(states) == 3 && states[2] == "high_cpu:resolved"
	})
	eng, err := alert.NewEngine(alert.Deps{DB: l.DB, Cfg: l.Cfg})
	if err != nil {
		t.Fatal(err)
	}
	eng.Fire(ctx, alert.Event{Rule: "ssh_rolled_back", Once: true, Text: "rollback"})
	l.PollOnce(ctx)
	l.PollOnce(ctx)
	eventually(t, "one-shot firing", func() bool {
		states := e.n.states()
		return len(states) == 4 && states[3] == "ssh_rolled_back:firing"
	})
	events, err := e.c.DB.ListEvents(ctx, db.EventFilter{State: "open", ServerID: srv.ID})
	if err != nil || len(events) != 0 {
		t.Fatalf("still open: %v %v", events, err)
	}

}

func TestOfflineDetection(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	s := db.Server{ID: "s1", Name: "web-01", Status: "online", LastSeen: time.Now().Add(-3 * time.Minute)}
	if err := e.c.DB.UpsertServer(ctx, s); err != nil {
		t.Fatal(err)
	}
	e.c.CheckOffline(ctx)
	e.c.CheckOffline(ctx) // dedup: still one alert
	ev, err := e.c.DB.OpenEvent(ctx, "agent_offline:s1")
	if err != nil || ev.Severity != "critical" || ev.ServerID != "s1" {
		t.Fatal(ev, err)
	}
	if got, _ := e.c.DB.GetServer(ctx, "s1"); got.Status != "offline" {
		t.Fatal(got.Status)
	}
	eventually(t, "offline notify", func() bool { return len(e.n.states()) == 1 })

	e.c.touch(ctx, "s1", time.Now())
	if _, err := e.c.DB.OpenEvent(ctx, "agent_offline:s1"); err == nil {
		t.Fatal("not resolved")
	}
	eventually(t, "resolve notify", func() bool {
		st := e.n.states()
		return len(st) == 2 && st[1] == "agent_offline:resolved"
	})
}

func TestRoutingAndFleetAPI(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.c.Cfg.Alerts.Routing = map[string][]string{"critical": {"pager"}, "tag:prod": {"ops"}}
	got := e.c.Channels(db.Server{Name: "a", Tags: []string{"prod"}}, "x", "critical")
	if strings.Join(got, ",") != "pager,ops" {
		t.Fatal(got)
	}

	for _, s := range []db.Server{{ID: "s1", Name: "web-01", Tags: []string{"prod"}}, {ID: "s2", Name: "db-01"}} {
		_ = e.c.DB.UpsertServer(ctx, s)
	}
	raw, _, err := e.c.API.Auth.CreateToken(ctx, "t", []string{auth.ScopeAdmin}, "test", 0)
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(e.c.API.Build())
	defer h.Close()
	call := func(method, path, body string, out any) int {
		req, _ := http.NewRequest(method, h.URL+"/api/v1"+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+raw)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil {
			json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}
	for _, body := range []string{`{"ids":["s1","s1"],"tags":["a"],"mode":"add"}`, `{"ids":["s1"],"tags":["bad tag"],"mode":"add"}`} {
		if c := call("POST", "/fleet/tags", body, nil); c != 400 {
			t.Fatal(c)
		}
	}
	if c := call("POST", "/fleet/tags", `{"ids":["s1","s2"],"tags":["new"],"mode":"add"}`, nil); c != 200 {
		t.Fatal(c)
	}
	if err := e.c.DB.UpdateTags(ctx, []string{"s1", "missing"}, []string{"prod"}, "remove"); err == nil {
		t.Fatal("partial update")
	}
	srv, _ := e.c.DB.GetServer(ctx, "s1")
	srv.Tags = []string{"agent"}
	if err := e.c.DB.UpsertServer(ctx, srv); err != nil {
		t.Fatal(err)
	}
	saved, err := e.c.DB.GetServer(ctx, "s1")
	if err != nil || !saved.TagsManaged || strings.Join(saved.Tags, ",") != "prod,new" {
		t.Fatal(saved, err)
	}
	if c := call("POST", "/fleet/tags", `{"ids":["s1","s2"],"tags":["new"],"mode":"remove"}`, nil); c != 200 {
		t.Fatal(c)
	}
	if c := call("POST", "/fleet/tags", `{"ids":["s1","s2"],"mode":"agent"}`, nil); c != 200 {
		t.Fatal(c)
	}
	saved, err = e.c.DB.GetServer(ctx, "s1")
	if err != nil || saved.TagsManaged || strings.Join(saved.Tags, ",") != "prod" {
		t.Fatal(saved, err)
	}
	var p db.Person
	if c := call("POST", "/fleet/people", `{"name":"budi","groups":["devs"]}`, &p); c != 200 {
		t.Fatal(c)
	}
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl budi@laptop"
	var k db.PersonKey
	if c := call("POST", "/fleet/people/budi/keys", `{"public_key":"`+key+`"}`, &k); c != 200 ||
		!strings.HasPrefix(k.Fingerprint, "SHA256:") {
		t.Fatal(c, k)
	}
	var push struct {
		Ops     []db.FleetOp `json:"ops"`
		Servers int          `json:"servers"`
	}
	if c := call("POST", "/fleet/keys/push", `{"group":"devs","user":"deploy","tag":"prod"}`, &push); c != 200 ||
		len(push.Ops) != 1 || push.Ops[0].ServerID != "s1" {
		t.Fatal(c, push)
	}
	if c := call("POST", "/fleet/keys/revoke", `{"fingerprint":"`+k.Fingerprint+`"}`, &push); c != 200 ||
		len(push.Ops) != 2 {
		t.Fatal(c, push)
	}
	if pp, _ := e.c.DB.GetPerson(ctx, "budi"); len(pp.Keys) != 0 {
		t.Fatal("revoked key still assigned to person")
	}
	// deleting a person removes their keys from every server, unless someone else owns the same key
	for _, n := range []string{"budi", "sari"} {
		if n == "sari" {
			if c := call("POST", "/fleet/people", `{"name":"sari"}`, nil); c != 200 {
				t.Fatal(c)
			}
		}
		if c := call("POST", "/fleet/people/"+n+"/keys", `{"public_key":"`+key+`"}`, nil); c != 200 {
			t.Fatal(c)
		}
	}
	if c := call("DELETE", "/fleet/people/budi", "", &push); c != 200 || len(push.Ops) != 0 {
		t.Fatal("shared key removed", c, push)
	}
	if c := call("DELETE", "/fleet/people/sari/keys/SHA256:none", "", nil); c != 404 {
		t.Fatal(c)
	}
	if c := call("DELETE", "/fleet/people/sari", "", &push); c != 200 || len(push.Ops) != 2 || push.Ops[0].Kind != "remove_key" {
		t.Fatal(c, push)
	}
	var ov []overviewRow
	if c := call("GET", "/fleet/overview", "", &ov); c != 200 || len(ov) != 2 {
		t.Fatal(c, ov)
	}
	var tk map[string]any
	if c := call("POST", "/fleet/enrollment-tokens", `{"name":"web-09"}`, &tk); c != 200 ||
		!strings.HasSuffix(tk["token"].(string), "."+e.c.CA.Pin()) {
		t.Fatal(c, tk)
	}
	if c := call("DELETE", "/servers/db-01", "", nil); c != 200 {
		t.Fatal(c)
	}
	if _, err := e.c.DB.GetServer(ctx, "s2"); err == nil {
		t.Fatal("server not deleted")
	}
}

func marshalKey(k *ecdsa.PrivateKey) ([]byte, error) {
	b, err := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}), err
}

func TestCentralAlertRetried(t *testing.T) {
	e := setup(t)
	e.n.mu.Lock()
	e.n.fails = 1
	e.n.mu.Unlock()
	e.c.route(t.Context(), "s1", db.AlertEvent{ID: "e1", RuleID: "agent_offline", Severity: "critical", State: "firing"})
	eventually(t, "first attempt", func() bool { e.n.mu.Lock(); defer e.n.mu.Unlock(); return e.n.fails == 0 })
	if len(e.n.states()) != 0 {
		t.Fatal("delivered too early")
	}
	for range 100 { // backoff 2 s, queue tick 5 s
		if len(e.n.states()) == 1 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("not retried")
}

func TestLinkOutageAlert(t *testing.T) {
	e := setup(t)
	tok, _, err := e.c.CreateEnrollToken(t.Context(), "web-01", "admin")
	if err != nil {
		t.Fatal(err)
	}
	l := agentLink(t, "127.0.0.1:1", tok) // nothing listens there
	evs := make(chan alert.Event, 100)
	l.Fire = func(_ context.Context, ev alert.Event) { evs <- ev }
	ctx, cancel := context.WithCancel(t.Context())
	run := func() (stop func()) {
		c, end := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { l.Run(c); close(done) }()
		return func() { end(); <-done }
	}
	defer cancel()
	next := func() alert.Event {
		select {
		case ev := <-evs:
			return ev
		case <-time.After(10 * time.Second):
			t.Fatal("no event")
			return alert.Event{}
		}
	}
	stop := run()
	if ev := next(); ev.Rule != "central_unreachable" || ev.Resolve {
		t.Fatal(ev)
	}
	stop()
	for len(evs) > 0 {
		<-evs
	}
	l.Cfg.Central.Addr = e.addr
	stop = run()
	defer stop()
	if ev := next(); !ev.Resolve {
		t.Fatal(ev)
	}
}

func TestBackupFailedAlert(t *testing.T) {
	e := setup(t)
	vm := e.c.VM
	e.c.backup(t.Context()) // the fake VictoriaMetrics has no snapshot API
	ev, err := e.c.DB.OpenEvent(t.Context(), "backup_failed")
	if err != nil || ev.Severity != "critical" || !strings.HasPrefix(ev.Summary, "Nightly backup failed: ") {
		t.Fatal(ev, err)
	}
	e.c.backup(t.Context())
	eventually(t, "reminder", func() bool {
		return slices.Equal(e.n.states(), []string{"backup_failed:firing", "backup_failed:reminder"})
	})
	e.c.VM = nil
	e.c.backup(t.Context())
	eventually(t, "resolve", func() bool { st := e.n.states(); return len(st) == 3 && st[2] == "backup_failed:resolved" })

	r, err := e.c.DB.GetRule(t.Context(), "backup_failed")
	if err != nil {
		t.Fatal(err)
	}
	r.Enabled = false
	if err := e.c.DB.UpsertRule(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	e.c.VM = vm
	e.c.backup(t.Context())
	if _, err := e.c.DB.OpenEvent(t.Context(), "backup_failed"); err == nil {
		t.Fatal("a disabled rule fired")
	}
}

func TestOldOpsExpire(t *testing.T) {
	e := setup(t)
	ctx, old := t.Context(), time.Now().Add(-OpTTL-time.Hour)
	for _, op := range []db.FleetOp{
		{ID: "add", Kind: "add_key", CreatedAt: old},
		{ID: "sent", Kind: "set_site", CreatedAt: old, Status: "sent"},
		{ID: "remove", Kind: "remove_key", CreatedAt: old},
		{ID: "new", Kind: "run_scan"},
	} {
		op.ServerID, op.Payload = "s1", json.RawMessage("{}")
		if err := e.c.DB.EnqueueOp(ctx, op); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.c.expireOps(ctx); err != nil {
		t.Fatal(err)
	}
	ops, err := e.c.DB.PendingOps(ctx, "s1")
	if err != nil || len(ops) != 2 || ops[0].ID != "remove" || ops[1].ID != "new" {
		t.Fatal(ops, err)
	}
	if op, err := e.c.DB.GetOp(ctx, "sent"); err != nil || op.Status != "failed" || op.DoneAt.IsZero() {
		t.Fatal(op, err)
	}
	// the server ran it after all and reports late; another server cannot answer for it
	e.c.opResult(ctx, "s2", &pb.OpResult{OpId: "sent", Ok: true})
	if op, _ := e.c.DB.GetOp(ctx, "sent"); op.Status != "failed" {
		t.Fatal(op)
	}
	e.c.opResult(ctx, "s1", &pb.OpResult{OpId: "sent", Ok: true})
	if op, _ := e.c.DB.GetOp(ctx, "sent"); op.Status != "done" {
		t.Fatal(op)
	}
}
