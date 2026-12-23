package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(&cobra.Command{Use: "doctor", Short: "Check API access, monitoring and backups", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		c, err := newClient()
		if err != nil {
			return err
		}
		c.hc.Timeout = 5 * time.Second
		checks, err := diagnose(c)
		if flagJSON {
			printJSON(checks)
		} else {
			for _, check := range checks {
				fmt.Printf("%s: %s\n", check.Name, check.Detail)
			}
		}
		return err
	}})
}

type diagnostic struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

func diagnose(c *client) ([]diagnostic, error) {
	var checks []diagnostic
	var failure error
	check := func(name, detail string, ok bool) {
		checks = append(checks, diagnostic{name, ok, detail})
		if !ok {
			failure = fmt.Errorf("one or more checks failed")
		}
	}
	var health struct{ OK, Central bool }
	if err := c.get("/health", nil, &health); err != nil {
		check("API", err.Error(), false)
		return checks, failure
	}
	check("API", fmt.Sprintf("healthy=%t", health.OK), health.OK)
	var status struct {
		Time      time.Time
		Collected time.Time `json:"collected_at"`
		Failed    []string  `json:"failed_collectors"`
		Docker    bool      `json:"docker_enabled"`
	}
	if err := c.get("/status", nil, &status); err != nil {
		check("Access", err.Error(), false)
		return checks, failure
	}
	check("Access", "authenticated", true)
	if health.Central {
		var servers []struct{ Connected bool }
		if err := c.get("/fleet/overview", nil, &servers); err != nil {
			check("Fleet", err.Error(), false)
		} else {
			offline := 0
			for _, server := range servers {
				if !server.Connected {
					offline++
				}
			}
			check("Fleet", fmt.Sprintf("%d of %d disconnected", offline, len(servers)), offline == 0)
		}
	} else {
		age := status.Time.Sub(status.Collected)
		if status.Collected.IsZero() {
			check("Metrics", "no snapshot; check the agent", false)
		} else {
			check("Metrics", "snapshot age "+age.Round(time.Second).String(), age <= 2*time.Minute)
		}
		if len(status.Failed) > 0 {
			check("Failed collectors", strings.Join(status.Failed, ", "), false)
		}
		if status.Docker {
			var containers []struct{}
			if err := c.get("/containers", nil, &containers); err != nil {
				check("Docker", err.Error(), false)
			} else {
				check("Docker", fmt.Sprintf("%d containers", len(containers)), true)
			}
		}
	}
	var backup struct{ State string }
	if err := c.get("/backup/health", nil, &backup); err != nil {
		check("Backup", err.Error(), false)
	} else {
		check("Backup", backup.State, backup.State == "ok" || (!health.Central && backup.State == "missing"))
	}
	return checks, failure
}
