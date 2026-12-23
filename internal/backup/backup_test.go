package backup

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tb12as/kurogane/internal/config"
	"github.com/tb12as/kurogane/internal/db"
	"github.com/tb12as/kurogane/internal/metricsdb"
	"github.com/tb12as/kurogane/internal/store"
)

func TestBackupRestore(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{ServerName: "c1", DataDir: dir}
	cfg.Server.VM.DataDir = filepath.Join(dir, "vm")
	ctx := context.Background()

	meta, err := db.Open(cfg.MetaDB())
	if err != nil {
		t.Fatal(err)
	}
	if err := meta.SetKV(ctx, "k", "before"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.AgentDB())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put("b", "k", "v1"); err != nil {
		t.Fatal(err)
	}

	// fake VM: snapshot dir with a symlinked data part like the real layout
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/snapshot/create":
			part := filepath.Join(cfg.Server.VM.DataDir, "data", "snapshots", "s1")
			os.MkdirAll(part, 0o700)
			os.WriteFile(filepath.Join(part, "part.bin"), []byte("series"), 0o600)
			snap := filepath.Join(cfg.Server.VM.DataDir, "snapshots", "s1")
			os.MkdirAll(snap, 0o700)
			os.Symlink("../../data/snapshots/s1", filepath.Join(snap, "data"))
			w.Write([]byte(`{"status":"ok","snapshot":"s1"}`))
		case "/snapshot/delete":
			w.Write([]byte(`{"status":"ok"}`))
		}
	}))
	defer vm.Close()

	dest := filepath.Join(dir, "backups")
	var last string
	for i := 0; i < 3; i++ {
		os.RemoveAll(filepath.Join(cfg.Server.VM.DataDir, "snapshots"))
		p, m, err := Run(ctx, Options{Cfg: cfg, DB: meta, Bolt: st.DB(), VM: metricsdb.New(vm.URL), Dest: dest, Keep: 2})
		if err != nil {
			t.Fatal(err)
		}
		if m.Files["kurogane.db"] == "" || m.Files["agent.db"] == "" || m.VMBytes != 6 {
			t.Fatalf("%+v", m)
		}
		if fi, _ := os.Stat(filepath.Join(p, "kurogane.db")); fi.Mode().Perm() != 0o600 {
			t.Fatalf("backup db mode %o", fi.Mode().Perm())
		}
		// give each backup a distinct timestamp without sleeping
		m.CreatedAt = time.Date(2000, 1, i+1, 0, 0, 0, 0, time.UTC)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "manifest.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		last = filepath.Join(dest, m.CreatedAt.Format(backupLayout))
		if err := os.Rename(p, last); err != nil {
			t.Fatal(err)
		}
	}
	ents, _ := os.ReadDir(dest)
	if len(ents) != 2 || ents[0].Name() != "kurogane-20000102-000000" {
		t.Fatalf("keep not applied: %d", len(ents))
	}

	meta.SetKV(ctx, "k", "after")
	meta.Close()
	st.Close()
	done, err := Restore(last, RestoreOpts{MetaDB: cfg.MetaDB(), AgentDB: cfg.AgentDB(), VMDir: cfg.Server.VM.DataDir})
	if err != nil {
		t.Fatal(err, done)
	}
	meta, err = db.Open(cfg.MetaDB())
	if err != nil {
		t.Fatal(err)
	}
	defer meta.Close()
	if v, _ := meta.GetKV(ctx, "k"); v != "before" {
		t.Fatalf("restored kv = %q", v)
	}
	st, err = store.Open(cfg.AgentDB())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var v string
	if err := st.Get("b", "k", &v); err != nil || v != "v1" {
		t.Fatal(v, err)
	}
	if b, _ := os.ReadFile(filepath.Join(cfg.Server.VM.DataDir, "data", "part.bin")); string(b) != "series" {
		t.Fatal("vm data not restored")
	}

	// tampered backup is refused
	os.WriteFile(filepath.Join(last, "kurogane.db"), []byte("x"), 0o600)
	if _, err := Restore(last, RestoreOpts{MetaDB: cfg.MetaDB()}); err == nil {
		t.Fatal("corrupt backup accepted")
	}
}

func TestPrunePreservesUnrelatedDirectories(t *testing.T) {
	dest := t.TempDir()
	unrelated := map[string]string{
		"kurogane-000-archive":             "",
		"kurogane-20000101-000000":         "",
		"kurogane-20000102-000000":         "{",
		"kurogane-20000103-000000":         `{"created_at":"2000-01-04T00:00:00Z","files":{}}`,
		"kurogane-20000104-000000":         `{"created_at":"2000-01-04T00:00:00Z","files":{}}`,
		"kurogane-20000105-000000.partial": "",
	}
	for name, manifest := range unrelated {
		dir := filepath.Join(dest, name)
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if manifest != "" {
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cfg := &config.Config{DataDir: t.TempDir()}
	meta, err := db.Open(cfg.MetaDB())
	if err != nil {
		t.Fatal(err)
	}
	defer meta.Close()
	if _, _, err := Run(t.Context(), Options{Cfg: cfg, DB: meta, Dest: dest, Keep: 1}); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dest); err != nil || len(entries) != len(unrelated)+1 {
		t.Fatalf("unexpected pruning: %v, %v", entries, err)
	}
}

func TestRestoreKeepsOriginalsOnFailure(t *testing.T) {
	dir := t.TempDir()
	live := t.TempDir()
	meta := filepath.Join(live, "kurogane.db")
	for _, f := range []string{meta, meta + "-wal", meta + "-shm"} {
		if err := os.WriteFile(f, []byte("original"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	m := Manifest{Files: map[string]string{}, VMSnapshot: "missing"}
	for _, name := range []string{"kurogane.db", "agent.db"} {
		src := filepath.Join(dir, name)
		if err := os.WriteFile(src, []byte("backup"), 0600); err != nil {
			t.Fatal(err)
		}
		hash, err := fileSHA(src)
		if err != nil {
			t.Fatal(err)
		}
		m.Files[name] = hash
	}
	for _, failure := range []string{"missing snapshot", "rename"} {
		t.Run(failure, func(t *testing.T) {
			opts := RestoreOpts{MetaDB: meta, VMDir: live}
			if failure == "rename" {
				m.VMSnapshot = ""
				// the live filename fits, but the pre-restore suffix exceeds the filesystem limit
				opts.AgentDB = filepath.Join(live, strings.Repeat("a", 245))
				if err := os.WriteFile(opts.AgentDB, []byte("agent"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0600); err != nil {
				t.Fatal(err)
			}
			if done, err := Restore(dir, opts); err == nil || len(done) != 0 {
				t.Fatalf("restore: %v %v", done, err)
			}
			for _, f := range []string{meta, meta + "-wal", meta + "-shm"} {
				if b, err := os.ReadFile(f); err != nil || string(b) != "original" {
					t.Fatalf("%s: %q %v", f, b, err)
				}
			}
		})
	}
}

func TestBackupHealth(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir(), ServerName: "agent"}
	check := func(want string, failed time.Time) {
		t.Helper()
		got, err := health(cfg, failed)
		if err != nil || got.State != want {
			t.Fatal(want, got, err)
		}
	}
	check("missing", time.Time{})
	d, err := db.Open(cfg.MetaDB())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	dir, _, err := Run(t.Context(), Options{Cfg: cfg, DB: d})
	if err != nil {
		t.Fatal(err)
	}
	check("ok", time.Time{})
	check("failed", time.Now().Add(time.Minute))
	if err := os.Remove(filepath.Join(dir, "kurogane.db")); err != nil {
		t.Fatal(err)
	}
	check("incomplete", time.Time{})
}

func TestBackupIncludesCentralCA(t *testing.T) {
	cfg := &config.Config{ServerName: "c", DataDir: t.TempDir()}
	meta, err := db.Open(cfg.MetaDB())
	if err != nil {
		t.Fatal(err)
	}
	defer meta.Close()
	if err := os.Mkdir(filepath.Join(cfg.DataDir, "ca"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range caFiles {
		if err := os.WriteFile(filepath.Join(cfg.DataDir, f), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir, _, err := Run(t.Context(), Options{Cfg: cfg, DB: meta, Dest: t.TempDir()})
	if err != nil || !isBackup(dir) {
		t.Fatal(dir, err)
	}
	fresh := t.TempDir() // a new host has no ca directory yet
	if _, err := Restore(dir, RestoreOpts{MetaDB: filepath.Join(fresh, "kurogane.db"), CADir: filepath.Join(fresh, "ca")}); err != nil {
		t.Fatal(err)
	}
	for _, f := range caFiles {
		st, err := os.Stat(filepath.Join(fresh, f))
		if b, _ := os.ReadFile(filepath.Join(fresh, f)); err != nil || string(b) != f || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %q %v", f, b, err)
		}
	}
}
