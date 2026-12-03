//go:build linux

package upgrade

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
)

// FenceStore is the recovery-role database surface that holds installation writes.
type FenceStore interface {
	UpgradeLocked(context.Context, work.ID) (bool, error)
	SetUpgradeFence(ctx context.Context, installation, attempt work.ID, action, version, stage string, expected, next, beginning bool,
		record func(uint64) error) error
	RecordUpgradeRejection(ctx context.Context, installation, attempt work.ID, action, version, stage string) error
	UpgradeTransaction(ctx context.Context, xact uint64) (string, error)
}

// DatabaseFence commits each transition event together with the installation write hold.
type DatabaseFence struct {
	Store        FenceStore
	Installation work.ID
}

func (f DatabaseFence) Locked(ctx context.Context) (bool, error) {
	return f.Store.UpgradeLocked(ctx, f.Installation)
}

// Begin holds writes. A resumed attempt starts from an installation that is already held.
func (f DatabaseFence) Begin(ctx context.Context, a Audit, resume bool, record func(uint64) error) error {
	return f.Store.SetUpgradeFence(ctx, f.Installation, a.ID, a.Action, a.Version, a.Stage, resume, true, true, record)
}

func (f DatabaseFence) Finish(ctx context.Context, a Audit, locked bool, record func(uint64) error) error {
	return f.Store.SetUpgradeFence(ctx, f.Installation, a.ID, a.Action, a.Version, a.Stage, true, locked, false, record)
}

func (f DatabaseFence) Transaction(ctx context.Context, xact uint64) (TransactionStatus, error) {
	status, err := f.Store.UpgradeTransaction(ctx, xact)
	return TransactionStatus(status), err
}

func (f DatabaseFence) Reject(ctx context.Context, a Audit) error {
	return f.Store.RecordUpgradeRejection(ctx, f.Installation, a.ID, a.Action, a.Version, a.Stage)
}
