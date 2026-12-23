package api

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/tb12as/kurogane/internal/alert"
)

func (s *Server) scheduleWeekly(ctx context.Context) (func(), error) {
	jobs := cron.New()
	_, err := jobs.AddFunc("0 9 * * 1", func() {
		if err := s.sendWeekly(ctx); err != nil {
			slog.Warn("weekly report failed", "err", err)
		}
	})
	if err != nil {
		return nil, err
	}
	jobs.Start()
	return func() { <-jobs.Stop().Done() }, nil
}

func (s *Server) sendWeekly(ctx context.Context) error {
	summary, err := s.loadEventSummary(ctx, url.Values{"since": {"7d"}})
	if err != nil {
		return err
	}
	a := alert.SummaryAlert(summary, s.Cfg.DashboardURL)
	a.Title = "Weekly health report · " + summary.To.Local().Format(time.DateOnly)
	previous, mean, err := s.DB.WeeklyStats(ctx, summary.From, summary.To)
	if err != nil {
		return err
	}
	a.Text += fmt.Sprintf("\nEvents vs previous week: %+d (%d last week)", summary.Total-previous, previous)
	if mean >= 0 {
		a.Text += fmt.Sprintf("\nMean time to resolution: %s", time.Duration(mean)*time.Second)
	}
	var soonest float64
	var found bool
	consider := func(days float64, ok bool) {
		if ok && (!found || days < soonest) {
			soonest, found = days, true
		}
	}
	if s.Central {
		servers, err := s.DB.ListServers(ctx)
		if err != nil {
			return err
		}
		online, graded, total := 0, 0, 0.0
		for _, srv := range servers {
			if srv.Status == "online" {
				online++
				if s.CertDays != nil {
					consider(s.CertDays(srv.ID))
				}
			}
			if srv.Grade != "" && srv.Score >= 0 {
				graded++
				total += srv.Score
			}
		}
		a.Text += fmt.Sprintf("\nOnline: %d/%d servers", online, len(servers))
		if graded > 0 {
			a.Text += fmt.Sprintf("\nMean hardening score: %.1f/100 (%d graded)", total/float64(graded), graded)
		}
	} else {
		scans, err := s.DB.ListScans(ctx, "local", 1)
		if err != nil {
			return err
		}
		if len(scans) > 0 {
			a.Text += fmt.Sprintf("\nLast hardening score: %.1f/100 (%s)", scans[0].Score, scans[0].Grade)
		}
		if s.Metrics != nil {
			if snap := s.Metrics.Latest(); snap != nil {
				for _, sample := range snap.Samples {
					consider(sample.Value, sample.Metric == "cert.days_left")
				}
				a.Text += fmt.Sprintf("\nSecurity updates: %d\nReboot required: %t\nCollector errors: %d", snap.System.SecurityUpdates, snap.System.RebootRequired, len(snap.FailedCollectors))
			}
		}
	}
	if found {
		a.Text += fmt.Sprintf("\nSoonest certificate expiry: %.1f days", soonest)
	}
	channel := s.Cfg.Alerts.WeeklyChannel
	if err := s.Alerts.SendSummary(ctx, channel, a); err != nil {
		return err
	}
	s.Audit.Record(ctx, "alert.weekly.send", channel, nil, summary.Total)
	return nil
}
