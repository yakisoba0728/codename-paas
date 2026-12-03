//go:build integration

package testkit

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ProcMemoryKiB reads a labeled memory counter from a Linux procfs report.
func ProcMemoryKiB(pid int, report, key string) (int64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/%s", pid, report))
	if err != nil {
		return 0, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		value, found := strings.CutPrefix(line, key+":")
		if !found {
			continue
		}
		counter, units, ok := strings.Cut(strings.TrimSpace(value), " ")
		if ok && strings.TrimSpace(units) == "kB" {
			return strconv.ParseInt(counter, 10, 64)
		}
		break
	}
	return 0, fmt.Errorf("%s: %s is unavailable for PID %d", report, key, pid)
}
