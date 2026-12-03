package buildkit

import (
	"errors"

	"golang.org/x/sys/unix"
)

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
