//go:build integration

package queue_test

import (
	"context"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/queue"
	"github.com/codename-dev/codename/internal/ports"
)

func TestReleasePeriodicJobsRunUnderWorkerRole(t *testing.T) {
	f := setup(t, "river")
	collect := make(chan struct{}, 1)
	polled := make(chan struct{}, 1)
	river, err := queue.NewRiver(f.worker.QueuePool(), f.worker.DispatchBinder, queue.RiverConfig{
		PollInterval:   100 * time.Millisecond,
		RetainWebhooks: f.worker.RetainGitHubDeliveries,
		ProcessWebhooks: func(ctx context.Context) error {
			return f.worker.ProcessGitHubBatches(ctx, func(context.Context, ports.QueuedGitHubDelivery, func(context.Context) (bool, error)) (bool, error) {
				return false, nil
			})
		},
		PollGitHub: func(context.Context) error {
			select {
			case polled <- struct{}{}:
			default:
			}
			return nil
		},
		CollectRegistryImages: func(context.Context) error {
			select {
			case collect <- struct{}{}:
			default:
			}
			return nil
		},
	})
	must(t, err)
	startConsumer(t, f.ctx, river, func(context.Context, ports.DispatchNotice) error { return nil })
	waitUntil(t, 20*time.Second, func() bool {
		var kinds int
		must(t, f.admin.QueryRow(f.ctx, `SELECT count(DISTINCT kind) FROM codename_queue.river_job
WHERE state='completed' AND kind IN ('webhook.retention','webhook.process','github.poll','registry.collect')`).Scan(&kinds))
		return kinds == 4
	})
	select {
	case <-collect:
	default:
		t.Fatal("registry collection callback did not run")
	}
	select {
	case <-polled:
	default:
		t.Fatal("GitHub polling callback did not run")
	}
	t.Log("River worker role completed webhook processing, 7-day retention, GitHub polling, and registry collection jobs")
}
