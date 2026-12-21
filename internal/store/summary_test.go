package store

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tb12as/kurogane/internal/collector"
	bolt "go.etcd.io/bbolt"
)

func TestUsageSummary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	open := func() *Store {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	now := time.Now().UTC()
	today := now.Truncate(24 * time.Hour)
	add := func(at time.Time, cpu float64, extra ...collector.Sample) {
		if err := s.Append(at, append(extra, collector.Sample{Metric: "cpu.total_pct", Value: cpu})); err != nil {
			t.Fatal(err)
		}
	}
	add(today.AddDate(0, 0, -31), 100)
	add(today.AddDate(0, 0, -10), 90)
	yesterday := today.AddDate(0, 0, -1)
	add(yesterday, 10, collector.Sample{Metric: "load.1", Value: 999})
	add(yesterday.Add(time.Second), 30)
	add(yesterday.Add(time.Minute), 40,
		collector.Sample{Metric: "mem.used_pct", Value: 33},
		collector.Sample{Metric: "redis.memory_used_bytes", Labels: map[string]string{"instance": "cache"}, Value: 512},
		collector.Sample{Metric: "redis.hit_ratio", Labels: map[string]string{"instance": "cache"}, Value: 0},
		collector.Sample{Metric: "redis.memory_used_bytes", Labels: map[string]string{"instance": "jobs"}, Value: 256})
	add(now.Add(-5*time.Minute), 50)
	add(now.Add(-4*time.Minute), 70)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	check := func(days int, mean float64, minutes int) {
		t.Helper()
		rows, err := s.Summary(today.AddDate(0, 0, 1-days), now)
		if err != nil {
			t.Fatal(err)
		}
		want := []Average{
			{"cpu.total_pct", "", mean, minutes},
			{"mem.used_pct", "", 33, 1},
			{"redis.memory_used_bytes", "cache", 512, 1},
			{"redis.hit_ratio", "cache", 0, 1},
			{"redis.memory_used_bytes", "jobs", 256, 1},
		}
		if len(rows) != len(want) {
			t.Fatalf("unexpected series: %+v", rows)
		}
		for _, v := range want {
			if !slices.Contains(rows, v) {
				t.Fatalf("%dd missing %+v in %+v", days, v, rows)
			}
		}
	}
	check(7, 45, 4)
	check(30, 54, 5)

	// simulate an upgrade from a store with only minute rollups
	if err := s.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(bDaily) }); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	add(now.Add(-4*time.Minute), 80)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open()
	defer s.Close()
	check(7, 47.5, 4)
	if err := s.Prune(24*time.Hour, 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	check(30, 56, 5)
	if err := s.ClearHistory(time.Hour); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Summary(yesterday, now)
	if err != nil || !slices.Equal(rows, []Average{{"cpu.total_pct", "", 65, 2}}) {
		t.Fatalf("partial clear: %+v, %v", rows, err)
	}
	if err := s.ClearHistory(0); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.Summary(yesterday, now); err != nil || len(rows) != 0 {
		t.Fatalf("clear all: %+v, %v", rows, err)
	}
}
