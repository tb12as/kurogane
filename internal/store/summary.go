package store

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/tb12as/kurogane/internal/collector"
	bolt "go.etcd.io/bbolt"
)

const SummaryDays = 30

var SummaryMetrics = []string{"cpu.total_pct", "mem.used_pct", "redis.memory_used_bytes", "redis.hit_ratio"}

type Average struct {
	Metric   string  `json:"metric"`
	Instance string  `json:"instance,omitempty"`
	Average  float64 `json:"average"`
	Minutes  int     `json:"minutes"`
}

type total struct {
	Sum     float64
	Minutes int
}

type totals map[string]total

func (t totals) add(key string, sum float64, minutes int) {
	v := t[key]
	v.Sum += sum
	v.Minutes += minutes
	if v.Minutes == 0 {
		delete(t, key)
		return
	}
	t[key] = v
}

func (s *Store) addMinute(t totals, data []byte, sign int) {
	readSamples(data, false, func(id uint64, avg, _ float64) {
		key := s.keys[id]
		metric, _, _ := strings.Cut(key, "{")
		if slices.Contains(SummaryMetrics, metric) {
			t.add(key, float64(sign)*avg, sign)
		}
	})
}

func putDay(b *bolt.Bucket, day int64, t totals) error {
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return b.Put(tsKey(day), data)
}

func (s *Store) rebuildDays(tx *bolt.Tx, start, end time.Time) error {
	b := tx.Bucket(bDaily)
	c := tx.Bucket(bRollup).Cursor()
	var day int64
	t := totals{}
	for k, v := c.Seek(tsKey(start.UnixMilli())); k != nil; k, v = c.Next() {
		ts := keyTime(k)
		if ts == nil || !ts.Before(end) {
			break
		}
		next := ts.Truncate(24 * time.Hour).UnixMilli()
		if next != day && len(t) > 0 {
			if err := putDay(b, day, t); err != nil {
				return err
			}
			clear(t)
		}
		day = next
		s.addMinute(t, v, 1)
	}
	if len(t) == 0 {
		return nil
	}
	return putDay(b, day, t)
}

func (s *Store) updateDaily(tx *bolt.Tx, k, previous, current []byte) error {
	b := tx.Bucket(bDaily)
	day := keyTime(k).Truncate(24 * time.Hour).UnixMilli()
	t := totals{}
	if data := b.Get(tsKey(day)); data != nil {
		if err := json.Unmarshal(data, &t); err != nil {
			return err
		}
		// a restart can replace a minute already included in the day
		s.addMinute(t, previous, -1)
	}
	s.addMinute(t, current, 1)
	return putDay(b, day, t)
}

func (s *Store) Summary(from, to time.Time) ([]Average, error) {
	s.rw.RLock()
	defer s.rw.RUnlock()
	t := totals{}
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bDaily).Cursor()
		for k, v := c.Seek(tsKey(from.UnixMilli())); k != nil && !keyTime(k).After(to); k, v = c.Next() {
			var day totals
			if err := json.Unmarshal(v, &day); err != nil {
				return err
			}
			for key, value := range day {
				t.add(key, value.Sum, value.Minutes)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]Average, 0, len(t))
	for key, v := range t {
		metric, labels := collector.ParseKey(key)
		out = append(out, Average{Metric: metric, Instance: labels["instance"], Average: v.Sum / float64(v.Minutes), Minutes: v.Minutes})
	}
	return out, nil
}
