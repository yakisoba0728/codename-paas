package cpipc

import (
	"context"
	"errors"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/ports"
)

const backupProbe = "/v1/backup-destinations/verify"

func StartBackupProbe(ctx context.Context, endpoint Endpoint, verify ports.BackupDestinationVerifier) (*Server, error) {
	if verify == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{backupProbe: procedure(func(ctx context.Context, probe ports.BackupProbe) (ports.BackupProbeResult, error) {
		if !probe.Valid() {
			return ports.BackupProbeResult{}, ErrDenied
		}
		result, err := verify(ctx, probe)
		if errors.Is(err, errcode.RES001) {
			return ports.BackupProbeResult{}, ErrDenied
		}
		return result, err
	})})
}

func NewBackupProbeClient(endpoint Endpoint) (ports.BackupDestinationVerifier, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, probe ports.BackupProbe) (ports.BackupProbeResult, error) {
		if !probe.Valid() {
			return ports.BackupProbeResult{}, errcode.REQ006
		}
		result, err := call[ports.BackupProbe, ports.BackupProbeResult](ctx, endpoint, backupProbe, probe)
		if errors.Is(err, ErrDenied) {
			return ports.BackupProbeResult{}, errcode.RES001
		}
		if err != nil || result.CheckedAt.IsZero() {
			return ports.BackupProbeResult{}, errcode.PLATFORM002
		}
		return result, nil
	}, nil
}
