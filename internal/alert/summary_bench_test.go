package alert

import (
	"strconv"
	"testing"
	"time"

	"github.com/tb12as/kurogane/internal/db"
)

func BenchmarkSummary10000(b *testing.B) {
	events := make([]db.AlertEvent, 10000)
	for i := range events {
		events[i] = db.AlertEvent{RuleID: strconv.Itoa(i % 40), ServerID: strconv.Itoa(i % 20), Severity: "warning", State: "resolved", Noise: i%7 == 0}
	}
	b.ReportAllocs()
	for b.Loop() {
		if Summarize(events, time.Time{}, time.Time{}).Total != len(events) {
			b.Fatal("incomplete summary")
		}
	}
}
