package recovery

import (
	"errors"
	"time"
)

const BackupInterval = 24 * time.Hour

var (
	ErrCheckpointDestination = errors.New("independent recovery checkpoint destination must be verified")
	ErrSharedDestination     = errors.New("backup and recovery checkpoint destinations must use separate storage and credentials")
)

type BackupPolicy struct {
	Evaluation                                                   bool
	CheckpointConfigured, CheckpointVerified, CheckpointSeparate bool
}

// Due is evaluated by the single installation scheduler using its durable last successful backup.
func (p BackupPolicy) Due(now, lastSuccess time.Time) (due, evidenceMissing bool, err error) {
	if p.CheckpointConfigured && !p.CheckpointSeparate {
		return false, false, ErrSharedDestination
	}
	evidenceMissing = !p.CheckpointConfigured || !p.CheckpointVerified
	if evidenceMissing && !p.Evaluation {
		return false, true, ErrCheckpointDestination
	}
	return lastSuccess.IsZero() || now.Sub(lastSuccess) >= BackupInterval, evidenceMissing, nil
}
