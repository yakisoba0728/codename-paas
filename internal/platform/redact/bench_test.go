package redact

import "testing"

func BenchmarkText(b *testing.B) {
	redactor := New("synthetic-known-secret")
	for _, bench := range []struct{ name, line string }{
		{"plain", "GET /api/items/42 200 1.2ms user-agent=probe request=0000000000000000000000000000002a"},
		{"credential", "POST /login 401 user=alice password=hunter2 authorization: Bearer abc.def"},
	} {
		b.Run(bench.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				redactor.Text(bench.line, 4096)
			}
		})
	}
}
