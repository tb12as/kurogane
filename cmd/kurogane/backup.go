package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	"github.com/tb12as/kurogane/internal/backup"
	"github.com/tb12as/kurogane/internal/config"
	"github.com/tb12as/kurogane/internal/db"
	"github.com/tb12as/kurogane/internal/metricsdb"
	"github.com/tb12as/kurogane/internal/store"
)

func init() {
	var dest string
	var central bool
	bk := &cobra.Command{
		Use:   "backup",
		Short: "Back up SQLite (VACUUM INTO), the agent store and, on the central server, its CA and a VictoriaMetrics snapshot",
		Long: "Runs inside the running agent/central server through the API; when none is running the files are " +
			"backed up directly. Backups land in server.backup.dest (mount an off-host target there). The secret key is " +
			"not included: store a copy elsewhere, or encrypted settings are unreadable after a restore.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			c, err := newClient()
			if central {
				c, err = fleetClient()
			}
			var out struct {
				Path string `json:"path"`
			}
			if err == nil {
				err = c.do("POST", "/backup", map[string]string{"dest": dest}, &out)
				var ne *net.OpError
				if err == nil || !errors.As(err, &ne) {
					if err == nil {
						backupDone(cfg, out.Path)
					}
					return err
				}
			}
			// nothing running: back up the files directly
			p, err := offlineBackup(cfg, dest, central)
			if err != nil {
				return err
			}
			backupDone(cfg, p)
			return nil
		},
	}
	bk.Flags().StringVar(&dest, "dest", "", "destination directory (default server.backup.dest)")
	bk.Flags().BoolVar(&central, "central", false, "back up the central server (adds the VictoriaMetrics snapshot)")

	var yes bool
	rs := &cobra.Command{
		Use:   "restore <backup-dir>",
		Args:  cobra.ExactArgs(1),
		Short: "Restore a backup; stop kurogane, kurogane-server and kurogane-vm first",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}
			for _, a := range []string{cfg.Listen, cfg.Server.HTTPListen} {
				if conn, err := net.DialTimeout("tcp", a, time.Second); err == nil {
					conn.Close()
					return fmt.Errorf("something is listening on %s: stop kurogane / kurogane-server first", a)
				}
			}
			if metricsdb.New(cfg.Server.VM.URL).Healthy(context.Background()) {
				return fmt.Errorf("VictoriaMetrics is running: `systemctl stop kurogane-vm` first")
			}
			if !yes {
				return fmt.Errorf("this replaces %s, %s and %s (old copies are kept as *.pre-restore-*): "+
					"re-run with --yes", cfg.MetaDB(), cfg.AgentDB(), cfg.Server.VM.DataDir)
			}
			done, err := backup.Restore(args[0], backup.RestoreOpts{MetaDB: cfg.MetaDB(), AgentDB: cfg.AgentDB(),
				VMDir: cfg.Server.VM.DataDir, CADir: filepath.Join(cfg.DataDir, "ca")})
			for _, d := range done {
				fmt.Println("restored", d)
			}
			if err != nil {
				return err
			}
			if _, err := os.Stat(cfg.SecretKey); err != nil {
				fmt.Printf("put your copy of the secret key at %s before starting: backups do not contain it\n", cfg.SecretKey)
			}
			fmt.Println("done: start the services again; data files must be owned by the kurogane user")
			return nil
		},
	}
	rs.Flags().BoolVar(&yes, "yes", false, "confirm replacing the current data")
	rootCmd.AddCommand(bk, rs)
}

func backupDone(cfg *config.Config, path string) {
	fmt.Println("backup written to", path)
	fmt.Fprintf(os.Stderr, "note: %s is not in the backup; keep a copy elsewhere\n", cfg.SecretKey)
}

func offlineBackup(cfg *config.Config, dest string, central bool) (string, error) {
	ctx := context.Background()
	meta, err := db.Open(cfg.MetaDB())
	if err != nil {
		return "", err
	}
	defer meta.Close()
	o := backup.Options{Cfg: cfg, DB: meta, Dest: dest, Keep: cfg.Server.Backup.Keep}
	if central {
		o.VM = metricsdb.New(cfg.Server.VM.URL)
		if !o.VM.Healthy(ctx) {
			o.VM = nil
			fmt.Println("VictoriaMetrics not running: metrics are not included")
		}
	} else {
		if _, err := os.Stat(cfg.AgentDB()); err != nil {
			return "", fmt.Errorf("agent store: %w", err)
		}
		st, err := store.Open(cfg.AgentDB())
		if err != nil {
			return "", fmt.Errorf("open agent store: %w", err)
		}
		defer st.Close()
		o.Bolt = st.DB()
	}
	p, _, err := backup.Run(ctx, o)
	return p, err
}
