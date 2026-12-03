//go:build integration

package kubernetes_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRolloutSamplerFinishesInFlightRequest(t *testing.T) {
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	started := make(chan struct{}, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		started <- struct{}{}
		time.Sleep(60 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = time.Second
	traffic := sampleTraffic(ctx, httpsProbe{client: client, endpoint: server.URL})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("sampler did not start")
	}
	stop()
	count := 0
	for sample := range traffic {
		if sample.err != nil {
			t.Errorf("in-flight request failed when sampling stopped: %v", sample.err)
		}
		count++
	}
	if count != 1 {
		t.Errorf("collected %d samples, want 1", count)
	}
}
