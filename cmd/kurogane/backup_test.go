package main

import (
	"os"
	"testing"

	"github.com/tb12as/kurogane/internal/config"
)

func TestOfflineBackupRequiresAgentStore(t *testing.T) {
	cfg := &config.Config{DataDir: t.TempDir()}
	dest := t.TempDir()
	if _, err := offlineBackup(cfg, dest, false); err == nil {
		t.Fatal("created a backup from a missing agent store")
	}
	if err := os.Mkdir(cfg.AgentDB(), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := offlineBackup(cfg, dest, false); err == nil {
		t.Fatal("ignored agent store open failure")
	}
	if files, err := os.ReadDir(dest); err != nil || len(files) != 0 {
		t.Fatalf("unexpected output: %v %v", files, err)
	}
}
