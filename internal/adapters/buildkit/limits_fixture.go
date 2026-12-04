//go:build integration

package buildkit

import "time"

// FixtureLimits lowers the real build limits for disposable integration tests.
type FixtureLimits struct {
	Timeout time.Duration
	Output  int64
	Memory  string
}

func (b *Builder) SetFixtureLimits(limits FixtureLimits) {
	if limits.Timeout > 0 && limits.Timeout < b.timeout {
		b.timeout = limits.Timeout
	}
	if limits.Output > 0 && limits.Output < b.outputMax {
		b.outputMax = limits.Output
	}
	if limits.Memory != "" {
		b.memoryLimit = limits.Memory
	}
}
