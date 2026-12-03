package buildkit

import (
	"context"
	"errors"
	"math/bits"
	"time"

	"golang.org/x/sys/unix"
)

type diskUnavailable struct{}

func (diskUnavailable) Error() string             { return "builder host disk space unavailable" }
func (diskUnavailable) RetryAfter() time.Duration { return idleFilterInterval }

var (
	ErrBuilderBusy      error = builderBusy{}
	ErrDiskUnavailable  error = diskUnavailable{}
	ErrBuildInterrupted       = errors.New("build interrupted by loss of isolation")
)

type builderBusy struct{}

func (builderBusy) Error() string             { return "builder slot busy" }
func (builderBusy) RetryAfter() time.Duration { return idleFilterInterval }

// CheckAdmission lets the input provider reject before checking out a context.
// Build checks again while owning the slot, immediately before starting Docker.
func (b *Builder) CheckAdmission(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case b.slot <- struct{}{}:
		defer func() { <-b.slot }()
		return b.checkAdmission()
	default:
		if b.managed && (!b.isolation.ready.Load() || b.isolation.missingEvents.Load()) {
			return ErrIsolationHeld
		}
		return ErrBuilderBusy
	}
}

func (b *Builder) takeSlot(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if b.managed {
		select {
		case b.slot <- struct{}{}:
			return nil
		default:
			if b.isolation.missingEvents.Load() || !b.isolation.ready.Load() {
				return ErrIsolationHeld
			}
			return ErrBuilderBusy
		}
	}
	select {
	case b.slot <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *Builder) checkAdmission() error {
	if err := b.admitBuild(); err != nil {
		return err
	}
	if b.managed {
		return b.diskCheck(b.artifactDir, maxArchive+uint64(b.cacheMaxMB)*1_000_000)
	}
	return nil
}

func requireDisk(path string, budget uint64) error {
	var stats unix.Statfs_t
	if err := unix.Statfs(path, &stats); err != nil {
		return errors.Join(ErrDiskUnavailable, err)
	}
	blockSize := stats.Frsize
	if blockSize == 0 {
		blockSize = stats.Bsize
	}
	if !availableDisk(stats.Bavail, blockSize, budget) {
		return ErrDiskUnavailable
	}
	return nil
}

func availableDisk(blocks uint64, blockSize int64, budget uint64) bool {
	if blockSize <= 0 {
		return false
	}
	high, low := bits.Mul64(blocks, uint64(blockSize))
	return high != 0 || low >= budget
}
