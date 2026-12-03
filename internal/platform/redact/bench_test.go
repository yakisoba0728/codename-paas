package redact

import (
	"strings"
	"testing"
)

func BenchmarkText(b *testing.B) {
	redactor := New("synthetic-known-secret")
	for _, bench := range []struct{ name, line string }{
		{"plain", "GET /api/items/42 200 1.2ms user-agent=probe request=0000000000000000000000000000002a"},
		{"credential", "POST /login 401 user=alice password=hunter2 authorization: Bearer abc.def"},
		{"colored", "\x1b[32mINFO\x1b[0m GET /api/items/42 200 1.2ms"},
		{"escapes-1k", strings.Repeat("\x1b[m", 1<<10)},
		{"escapes-16k", strings.Repeat("\x1b[m", 16<<10)},
	} {
		b.Run(bench.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				redactor.Text(bench.line, 4096)
			}
		})
	}
}
