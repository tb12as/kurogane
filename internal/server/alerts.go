package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/tb12as/kurogane/internal/alert"
	"github.com/tb12as/kurogane/internal/db"
	"github.com/tb12as/kurogane/internal/notify"
	"github.com/tb12as/kurogane/internal/pb"
)

// agentAlert stores an agent's alert event under the server id and routes state changes.
// repeated states are silent unless severity escalates
func (c *Central) agentAlert(ctx context.Context, id string, a *pb.AlertEvent) {
	ev := db.AlertEvent{ID: id + ":" + a.Id, RuleID: a.Rule, ServerID: id, Fingerprint: id + ":" + a.Fingerprint,
		State: a.State, Severity: a.Severity, Summary: a.Summary, StartedAt: unixOr0(a.StartedAt),
		ResolvedAt: unixOr0(a.ResolvedAt)}
	if json.Valid([]byte(a.Payload)) {
		ev.Payload = json.RawMessage(a.Payload)
	}
	escalated := false
	notifyIt := true
	if prev, err := c.DB.GetEvent(ctx, ev.ID); err == nil {
		escalated = ev.State != "resolved" && alert.Escalated(prev.Severity, ev.Severity)
		notifyIt = prev.State != ev.State || escalated
		ev.LastSentAt, ev.AckedAt, ev.AckedBy, ev.Noise = prev.LastSentAt, prev.AckedAt, prev.AckedBy, prev.Noise
	} else if open, err := c.DB.OpenEvent(ctx, ev.Fingerprint); err == nil && open.ID != ev.ID && ev.State == "firing" {
		notifyIt = false // same condition already firing under another event id (agent restart)
	}
	if notifyIt && !escalated && ev.State != "firing" && ev.State != "resolved" {
		notifyIt = false
	}
	if notifyIt {
		ev.LastSentAt = time.Now()
	}
	if err := c.DB.SaveEvent(ctx, ev); err != nil {
		slog.Error("save agent alert", "err", err)
		return
	}
	if notifyIt {
		var payload struct {
			Once bool `json:"once"`
		}
		_ = json.Unmarshal(ev.Payload, &payload)
		if escalated || payload.Once {
			ev.State, ev.ResolvedAt = "firing", time.Time{}
		}
		c.route(ctx, id, ev)
	}
}

func unixOr0(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// CheckOffline marks servers without a heartbeat for server.offline_after as offline and fires agent_offline.
func (c *Central) CheckOffline(ctx context.Context) {
	after := c.Cfg.Server.OfflineAfter
	if after <= 0 {
		after = 2 * time.Minute
	}
	srvs, err := c.DB.ListServers(ctx)
	if err != nil {
		return
	}
	now := time.Now()
	for _, s := range srvs {
		if s.Status != "online" || now.Sub(s.LastSeen) < after {
			continue
		}
		_ = c.DB.TouchServer(ctx, s.ID, s.LastSeen, "offline")
		c.audit(ctx, s.ID, "fleet.agent_offline", s.Name, nil)
		c.raise(ctx, db.AlertEvent{RuleID: "agent_offline", ServerID: s.ID, Fingerprint: "agent_offline:" + s.ID,
			Severity: "critical", Summary: fmt.Sprintf("Agent offline: no heartbeat from %s for %s", s.Name,
				now.Sub(s.LastSeen).Round(time.Second))}, false)
	}
}

// raise opens an alert found by the central server itself. If it is already open, remind sends it again
// unless someone acknowledged it.
func (c *Central) raise(ctx context.Context, ev db.AlertEvent, remind bool) {
	if r, err := c.DB.GetRule(ctx, ev.RuleID); err == nil && !r.Enabled {
		return
	}
	now, state := time.Now(), "firing"
	if open, err := c.DB.OpenEvent(ctx, ev.Fingerprint); err == nil {
		if !remind || open.State == "acknowledged" {
			return
		}
		open.Summary, state = ev.Summary, "reminder"
		ev = open
	} else {
		ev.ID, ev.State, ev.StartedAt = db.NewID(), state, now
	}
	ev.LastSentAt = now
	if err := c.DB.SaveEvent(ctx, ev); err != nil {
		slog.Error("save alert", "rule", ev.RuleID, "err", err)
		return
	}
	ev.State = state
	c.route(ctx, ev.ServerID, ev)
}

// resolve closes the open alert with this fingerprint, if any.
func (c *Central) resolve(ctx context.Context, fp, summary string) {
	ev, err := c.DB.OpenEvent(ctx, fp)
	if err != nil {
		return
	}
	ev.State, ev.ResolvedAt, ev.LastSentAt = "resolved", time.Now(), time.Now()
	ev.Summary = summary
	if err := c.DB.SaveEvent(ctx, ev); err != nil {
		return
	}
	c.route(ctx, ev.ServerID, ev)
}

// Channels resolves alert routing for a server. alerts.routing keys: a severity ("critical"), "rule:<id>",
// "server:<name>", "tag:<tag>" and "default"; the union of matches is used, then "default", then every channel.
func (c *Central) Channels(srv db.Server, rule, severity string) []string {
	r := c.Cfg.Alerts.Routing
	seen := map[string]bool{}
	var out []string
	add := func(k string) {
		for _, ch := range r[k] {
			if !seen[ch] {
				seen[ch] = true
				out = append(out, ch)
			}
		}
	}
	add(severity)
	add("rule:" + rule)
	add("server:" + srv.Name)
	for _, t := range srv.Tags {
		add("tag:" + t)
	}
	if len(out) == 0 {
		add("default")
	}
	if len(out) == 0 && len(r) == 0 {
		for _, ch := range c.API.Alerts.Channels() {
			out = append(out, ch.Name)
		}
	}
	return out
}

// route queues ev for the server's channels; the alert engine delivers it with retries.
func (c *Central) route(ctx context.Context, id string, ev db.AlertEvent) {
	srv, err := c.DB.GetServer(ctx, id)
	if err != nil {
		srv = db.Server{ID: id, Name: id}
	}
	if ev.State != "resolved" && c.API.Alerts.Silenced(ctx, ev.RuleID, srv.ID, srv.Name, srv.Tags, nil) {
		return
	}
	names := c.Channels(srv, ev.RuleID, ev.Severity)
	if len(names) == 0 {
		return
	}
	a := notify.Alert{ID: ev.ID, Rule: ev.RuleID, Server: srv.Name, Severity: ev.Severity, State: ev.State,
		Title: ev.Summary, Text: ev.Summary, StartedAt: ev.StartedAt, ResolvedAt: ev.ResolvedAt, DashboardURL: c.Cfg.DashboardURL}
	if rule, err := c.DB.GetRule(ctx, ev.RuleID); err == nil {
		a.Runbook = rule.Runbook
	}
	c.API.Alerts.Enqueue(ctx, names, a)
}
