package collector

import (
	"context"
	"testing"

	"github.com/tb12as/kurogane/internal/config"
)

type fixedSamples []Sample

func (s fixedSamples) Collect(context.Context) ([]Sample, error) { return s, nil }

// isolate dispatch and snapshot assembly from host-specific I/O
func BenchmarkDispatch(b *testing.B) {
	m := NewManager(config.Collector{Redis: config.Redis{Enabled: "off"}}, nil)
	m.cols = make([]named, 10)
	for i := range m.cols {
		m.cols[i].c = make(fixedSamples, 20)
	}
	ctx := b.Context()
	b.ReportAllocs()
	for b.Loop() {
		m.collect(ctx, 0)
	}
}
