// Package backup implements `kurogane backup` / `restore` (PRD §9 backups, §11.4): SQLite VACUUM INTO, the
// agent's bbolt store and, on the central server, its CA and a VictoriaMetrics snapshot, copied into cfg.Server.Backup.Dest.
// Off-host copies are the operator's mount or rsync target.
package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/tb12as/kurogane/internal/api"
	"github.com/tb12as/kurogane/internal/auth"
	"github.com/tb12as/kurogane/internal/config"
	"github.com/tb12as/kurogane/internal/db"
	"github.com/tb12as/kurogane/internal/metricsdb"
	bolt "go.etcd.io/bbolt"
)

const backupLayout = "kurogane-20060102-150405"

// caFiles is the central CA. Without it every agent must enroll again after a restore.
var caFiles = []string{"ca/ca.crt", "ca/ca.key"}

// dataFiles are the files a backup can hold, relative to its directory.
var dataFiles = append([]string{"kurogane.db", "agent.db"}, caFiles...)

// Options selects what to back up; nil stores are skipped.
type Options struct {
	Cfg  *config.Config
	DB   db.Store
	Bolt *bolt.DB
	VM   *metricsdb.Client
	Dest string // default cfg.Server.Backup.Dest, else data_dir/backups
	Keep int    // 0 = keep all
}

// Manifest describes one backup directory.
type Manifest struct {
	CreatedAt  time.Time         `json:"created_at"`
	Server     string            `json:"server"`
	Files      map[string]string `json:"files"` // name -> sha256
	VMSnapshot string            `json:"vm_snapshot,omitempty"`
	VMBytes    int64             `json:"vm_bytes,omitempty"`
}

func init() {
	api.Register(func(s *api.Server) {
		s.Route("GET /backup/health", auth.ScopeRead, func(r *http.Request) (any, error) {
			serverID := "local"
			if s.Central {
				serverID = "central"
			}
			failures, err := s.DB.ListAudit(r.Context(), db.AuditFilter{ServerID: serverID, Action: "backup.failed", Limit: 1})
			if err != nil {
				return nil, err
			}
			var failed time.Time
			if len(failures) > 0 {
				failed = failures[0].TS
			}
			return health(s.Cfg, failed)
		})
		s.Route("POST /backup", auth.ScopeAdmin, func(r *http.Request) (any, error) {
			var q struct {
				Dest string `json:"dest"`
			}
			if err := api.Decode(r, &q); err != nil {
				return nil, err
			}
			o := Options{Cfg: s.Cfg, DB: s.DB, Dest: q.Dest, Keep: s.Cfg.Server.Backup.Keep}
			if s.Store != nil {
				o.Bolt = s.Store.DB()
			}
			if s.Central {
				o.VM = metricsdb.New(s.Cfg.Server.VM.URL)
			}
			dir, m, err := Run(r.Context(), o)
			if err != nil {
				if q.Dest == "" || q.Dest == DefaultDest(s.Cfg) {
					s.Audit.Record(r.Context(), "backup.failed", "", nil, nil)
				}
				return nil, err
			}
			s.Audit.Record(r.Context(), "backup.create", dir, nil, m)
			return map[string]any{"path": dir, "manifest": m}, nil
		})
	})
}

// DefaultDest returns the configured backup destination.
func DefaultDest(cfg *config.Config) string {
	if cfg.Server.Backup.Dest != "" {
		return cfg.Server.Backup.Dest
	}
	return cfg.BackupDir()
}

// Run writes a new backup directory and prunes old ones beyond Keep.
func Run(ctx context.Context, o Options) (string, Manifest, error) {
	if o.Dest == "" {
		o.Dest = DefaultDest(o.Cfg)
	}
	m := Manifest{CreatedAt: time.Now().UTC(), Server: o.Cfg.ServerName, Files: map[string]string{}}
	final := filepath.Join(o.Dest, m.CreatedAt.Format(backupLayout))
	tmp := final + ".partial"
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return "", m, fmt.Errorf("create %s: %w (check backup.dest is mounted and writable)", tmp, err)
	}
	fail := func(err error) (string, Manifest, error) {
		os.RemoveAll(tmp)
		return "", m, err
	}
	if o.DB != nil {
		if err := o.DB.VacuumInto(ctx, filepath.Join(tmp, "kurogane.db")); err != nil {
			return fail(fmt.Errorf("sqlite VACUUM INTO: %w", err))
		}
	}
	if o.Bolt != nil {
		err := o.Bolt.View(func(tx *bolt.Tx) error { return tx.CopyFile(filepath.Join(tmp, "agent.db"), 0o600) })
		if err != nil {
			return fail(fmt.Errorf("bbolt copy: %w", err))
		}
	}
	for _, f := range caFiles {
		src := filepath.Join(o.Cfg.DataDir, f)
		if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
			continue // an agent has no CA
		}
		if err := os.MkdirAll(filepath.Join(tmp, "ca"), 0o700); err != nil {
			return fail(err)
		}
		if err := copyFile(src, filepath.Join(tmp, f)); err != nil {
			return fail(fmt.Errorf("copy central CA: %w", err))
		}
	}
	for _, f := range dataFiles {
		p := filepath.Join(tmp, f)
		if _, err := os.Stat(p); err != nil {
			continue
		}
		_ = os.Chmod(p, 0o600)
		s, err := fileSHA(p)
		if err != nil {
			return fail(err)
		}
		m.Files[f] = s
	}
	if o.VM != nil {
		name, err := o.VM.Snapshot(ctx)
		if err != nil {
			return fail(err)
		}
		m.VMSnapshot = name
		src := filepath.Join(o.Cfg.Server.VM.DataDir, "snapshots", name)
		m.VMBytes, err = copyTree(src, filepath.Join(tmp, "vm"))
		_ = o.VM.DeleteSnapshot(context.WithoutCancel(ctx), name)
		if err != nil {
			return fail(fmt.Errorf("copy VictoriaMetrics snapshot %s: %w", src, err))
		}
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(tmp, "manifest.json"), b, 0o600); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return fail(err)
	}
	if o.Keep > 0 {
		prune(o.Dest, o.Keep)
	}
	return final, m, nil
}

type backupHealth struct {
	State       string    `json:"state"`
	LastSuccess time.Time `json:"last_success,omitzero"`
}

func health(cfg *config.Config, failed time.Time) (*backupHealth, error) {
	dest := DefaultDest(cfg)
	entries, err := os.ReadDir(dest)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, api.Errf(500, "cannot read backup directory")
	}
	out := &backupHealth{State: "missing"}
	for i := len(entries) - 1; i >= 0; i-- {
		entry := entries[i]
		if !entry.IsDir() {
			continue
		}
		if _, err := time.Parse(backupLayout, entry.Name()); err != nil {
			continue
		}
		var m Manifest
		valid := checkManifest(filepath.Join(dest, entry.Name()), &m)
		if m.Server != "" && m.Server != cfg.ServerName {
			continue
		}
		if !valid || m.CreatedAt.After(time.Now()) {
			out.State = "incomplete"
			continue
		}
		out.LastSuccess = m.CreatedAt
		if out.State == "missing" {
			out.State = "ok"
			if time.Since(out.LastSuccess) > 36*time.Hour {
				out.State = "stale"
			}
		}
		break
	}
	if failed.After(out.LastSuccess) {
		out.State = "failed"
	}
	return out, nil
}

func isBackup(dir string) bool { return checkManifest(dir, &Manifest{}) }

func checkManifest(dir string, m *Manifest) bool {
	name := filepath.Base(dir)
	if _, err := time.Parse(backupLayout, name); err != nil {
		return false
	}
	path := filepath.Join(dir, "manifest.json")
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Size() > 64<<10 {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, m) != nil || m.CreatedAt.IsZero() || m.CreatedAt.UTC().Format(backupLayout) != name {
		return false
	}
	for file, sum := range m.Files {
		if !slices.Contains(dataFiles, file) {
			return false
		}
		if hash, err := hex.DecodeString(sum); err != nil || len(hash) != sha256.Size {
			return false
		}
		if fi, err := os.Lstat(filepath.Join(dir, file)); err != nil || !fi.Mode().IsRegular() {
			return false
		}
	}
	if m.VMSnapshot != "" {
		fi, err := os.Lstat(filepath.Join(dir, "vm"))
		return err == nil && fi.IsDir()
	}
	return len(m.Files) > 0
}

func prune(dest string, keep int) {
	ents, err := os.ReadDir(dest)
	if err != nil {
		return
	}
	var dirs []string
	for _, e := range ents {
		if e.IsDir() && isBackup(filepath.Join(dest, e.Name())) {
			dirs = append(dirs, e.Name())
		}
	}
	// os.ReadDir returns timestamped names in chronological order
	for len(dirs) > keep {
		os.RemoveAll(filepath.Join(dest, dirs[0]))
		dirs = dirs[1:]
	}
}

// RestoreOpts says where to restore to. Services must be stopped first (the caller checks).
type RestoreOpts struct {
	MetaDB  string // sqlite path
	AgentDB string // bbolt path
	VMDir   string // VictoriaMetrics storageDataPath
	CADir   string // central CA directory (data_dir/ca)
}

// Restore replaces the databases with the backup in dir. Existing files are kept as *.pre-restore-<ts>.
func Restore(dir string, o RestoreOpts) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("%s is not a kurogane backup (no manifest.json): %w", dir, err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	for f, want := range m.Files {
		got, err := fileSHA(filepath.Join(dir, f))
		if err != nil || got != want {
			return nil, fmt.Errorf("backup file %s is corrupt (checksum mismatch): use another backup", f)
		}
	}
	type replacement struct {
		dst, staged      string
		saved, installed bool
	}
	var files []replacement
	var done []string
	var temps []string
	defer func() {
		for _, dir := range temps {
			os.RemoveAll(dir)
		}
	}()
	stage := func(src, dst string) (int64, error) {
		tmp, err := os.MkdirTemp(filepath.Dir(dst), ".kurogane-restore-")
		if err != nil {
			return 0, err
		}
		temps = append(temps, tmp)
		staged := filepath.Join(tmp, "new")
		size, err := copyTree(src, staged)
		if err != nil {
			return 0, err
		}
		files = append(files, replacement{dst: dst, staged: staged})
		return size, nil
	}
	dsts := []struct{ name, dst string }{{"kurogane.db", o.MetaDB}, {"agent.db", o.AgentDB}}
	for _, f := range caFiles {
		if _, ok := m.Files[f]; !ok || o.CADir == "" {
			continue
		}
		if err := os.MkdirAll(o.CADir, 0o700); err != nil {
			return nil, err
		}
		dsts = append(dsts, struct{ name, dst string }{f, filepath.Join(o.CADir, filepath.Base(f))})
	}
	for _, db := range dsts {
		if _, ok := m.Files[db.name]; !ok || db.dst == "" {
			continue
		}
		if _, err := stage(filepath.Join(dir, db.name), db.dst); err != nil {
			return nil, err
		}
		if db.name == "kurogane.db" {
			// keep the original SQLite sidecars with the pre-restore database
			for _, ext := range []string{"-wal", "-shm"} {
				files = append(files, replacement{dst: db.dst + ext})
			}
		}
		done = append(done, db.dst)
	}
	if m.VMSnapshot != "" && o.VMDir != "" {
		src := filepath.Join(dir, "vm")
		entries, err := os.ReadDir(src)
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			return nil, errors.New("empty VictoriaMetrics snapshot")
		}
		if err := os.MkdirAll(o.VMDir, 0700); err != nil {
			return nil, err
		}
		var total int64
		for _, e := range entries {
			n, err := stage(filepath.Join(src, e.Name()), filepath.Join(o.VMDir, e.Name()))
			if err != nil {
				return nil, err
			}
			total += n
		}
		if total != m.VMBytes {
			return nil, fmt.Errorf("VictoriaMetrics snapshot size mismatch: got %d bytes, expected %d", total, m.VMBytes)
		}
		done = append(done, o.VMDir)
	}
	suffix := ".pre-restore-" + time.Now().Format("20060102-150405.000000000")
	rollback := func(cause error) error {
		for i := len(files) - 1; i >= 0; i-- {
			f := files[i]
			if f.installed {
				if err := os.Rename(f.dst, f.staged); err != nil {
					cause = errors.Join(cause, fmt.Errorf("undo install: %w", err))
					continue
				}
			}
			if f.saved {
				if err := os.Rename(f.dst+suffix, f.dst); err != nil {
					cause = errors.Join(cause, fmt.Errorf("restore original: %w", err))
				}
			}
		}
		return cause
	}
	for i := range files {
		f := &files[i]
		err := os.Rename(f.dst, f.dst+suffix)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, rollback(err)
		}
		f.saved = err == nil
		if f.staged != "" {
			if err := os.Rename(f.staged, f.dst); err != nil {
				return nil, rollback(err)
			}
			f.installed = true
		}
	}
	return done, nil
}

func fileSHA(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// copyTree copies src into dst following symlinks (VM snapshot dirs are symlinks to hard-linked parts).
func copyTree(src, dst string) (int64, error) {
	st, err := os.Stat(src)
	if err != nil {
		return 0, err
	}
	if !st.IsDir() {
		return st.Size(), copyFile(src, dst)
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return 0, err
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return 0, err
	}
	var n int64
	for _, e := range ents {
		k, err := copyTree(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name()))
		if err != nil {
			return n, err
		}
		n += k
	}
	return n, nil
}
