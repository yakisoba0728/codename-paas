package bootstrap

import (
	"context"
	"errors"
	"os"
	"strconv"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func configuredEnrollmentLookup(ctx context.Context, store *postgres.Store, installation work.ID) (*cpipc.Server, error) {
	path := os.Getenv("CODENAME_ENROLLMENT_LOOKUP_SOCKET")
	peer := os.Getenv("CODENAME_ENROLLMENT_LOOKUP_SIGNER_UID")
	if path == "" && peer == "" {
		return nil, nil
	}
	uid, err := strconv.ParseUint(peer, 10, 32)
	if err != nil || path == "" || uid == 0 || uid > uint64(^uint32(0)) {
		return nil, errAPIConfiguration
	}
	return cpipc.StartEnrollmentLookup(ctx, cpipc.Endpoint{Path: path, PeerUID: uint32(uid)},
		func(ctx context.Context, mac work.Digest) (ports.EnrollmentKey, error) {
			result, err := store.LocateEnrollment(ctx, installation, mac)
			if errors.Is(err, postgres.ErrNotFound) || errors.Is(err, postgres.ErrTenantScope) {
				return ports.EnrollmentKey{}, cpipc.ErrDenied
			}
			return result, err
		})
}
