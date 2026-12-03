package ports

import (
	"context"
	"time"
)

type ReleaseQuery struct {
	Scope       TenantScope
	Application ID
	ID          ID
	Before      ID
	BeforeTime  time.Time
	AsOf        time.Time
	Limit       int32
}

type RevisionRecord struct {
	ID        ID
	Digest    string
	CreatedAt time.Time
	SourceSHA *string
	Artifacts []ID
	Secrets   []ID
}

type ReleaseRecord struct {
	ID                 ID
	Revision           ID
	Generation         int64
	ObservedGeneration int64
	CreatedAt          time.Time
	Phase              string
	Placements         []ReleasePlacementRecord
	Targets            []ReleaseTargetRecord
}

type ReleasePlacementRecord struct {
	ID          ID
	Active      ID
	LastHealthy ID
}

type ReleaseTargetRecord struct {
	ID         ID
	Revision   ID
	Phase      string
	ObservedAt time.Time
}

type ReleaseReader interface {
	Revisions(context.Context, ReleaseQuery) ([]RevisionRecord, error)
	Releases(context.Context, ReleaseQuery) ([]ReleaseRecord, error)
}

func (r RevisionRecord) CursorPosition() (ID, time.Time) { return r.ID, r.CreatedAt }
func (r ReleaseRecord) CursorPosition() (ID, time.Time)  { return r.ID, r.CreatedAt }

type ReleaseOperation struct {
	Scope       TenantScope
	Operation   Operation
	Subject     ID
	SubjectKind string
	Release     ID
	CreatedAt   time.Time
	FinishedAt  *time.Time
	Failure     *string
}
