//go:build integration

package queue

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
)

// PauseDefaultForIntegration pauses job dispatch while the worker still processes receipts.
func PauseDefaultForIntegration(ctx context.Context, pool *pgxpool.Pool) (func(context.Context) error, error) {
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema})
	if err != nil {
		return nil, err
	}
	if err := client.QueuePause(ctx, river.QueueDefault, nil); err != nil {
		return nil, err
	}
	return func(ctx context.Context) error { return client.QueueResume(ctx, river.QueueDefault, nil) }, nil
}
