package egress

import (
	"testing"
	"time"
)

func TestRetryAfter(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value string
		want  time.Duration
	}{
		{"seconds", "4", 4 * time.Second},
		{"largest delay", "8589934591", 8589934591 * time.Second},
		{"overflow", "8589934592", 0},
		{"negative", "-1", 0},
		{"missing", "", 0},
		{"invalid", "tomorrow", 0},
		{"past date", time.Unix(0, 0).UTC().Format(time.RFC1123), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := RetryAfter(BoundedResponse{Header: map[string][]string{"Retry-After": {tt.value}}}); got != tt.want {
				t.Fatalf("retry after = %v, want %v", got, tt.want)
			}
		})
	}

	deadline := time.Now().UTC().Truncate(time.Second).Add(time.Hour)
	before := time.Until(deadline)
	got := RetryAfter(BoundedResponse{Header: map[string][]string{"Retry-After": {deadline.Format(time.RFC1123)}}})
	if after := time.Until(deadline); got < after || got > before {
		t.Fatalf("retry after = %v, want between %v and %v", got, after, before)
	}
}
