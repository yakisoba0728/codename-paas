package ports

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type OrganizationRows interface {
	OrganizationName(context.Context) (string, error)
}

type ProjectRows interface {
	ProjectName(context.Context, ID) (string, error)
}

type TrustRows interface {
	TrustGeneration(context.Context) (work.Generation, error)
}

type InventoryRows interface {
	Target(context.Context, ID) (work.TargetRef, error)
}

type WorkloadRows interface {
	Resource(context.Context, ID) (work.ResourceRef, error)
}

type RouteRows interface {
	Route(context.Context, ID) (runtime.RouteIntent, error)
}

type ObservationRows interface {
	Observation(context.Context, ID) (runtime.Observation, error)
}

type SecretMetadataRows interface {
	SecretVersion(context.Context, ID) (SecretVersionRef, error)
}

type OutboxRows interface {
	InsertNotice(context.Context, DispatchNotice) error
}

type InstallationRows interface {
	InstallationID(context.Context) (ID, error)
}

type RecoveryCheckpointRows interface {
	Checkpoint(context.Context) (VerifiedCheckpoint, error)
}

type InstallIdentityRows interface {
	Operator(context.Context, SubjectID) (Principal, error)
}
