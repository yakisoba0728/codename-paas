package ports

import (
	"context"
	"encoding/json"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

type HierarchyReader interface {
	MemberOrganizations(context.Context, Principal) ([]work.ID, error)
	ReadHierarchy(context.Context, HierarchyQuery) ([]HierarchyRecord, error)
}

type HierarchyQuery struct {
	Scope     model.ScopeRef
	Kind      string
	ID, After work.ID
	Limit     int32
}

type HierarchyRecord struct {
	ID                             work.ID
	Name                           string
	Generation, Version            int64
	CreatedAt, UpdatedAt           time.Time
	Protected                      bool
	MutableKeys, ConfirmationRisks []string
	Spec                           json.RawMessage
	Phase                          string
	ObservedGeneration             int64
	// Retained lists an application's failed candidates still kept on their
	// targets, and RetainedAt when its rollout last observed a stage.
	Retained   []RetainedInstance
	RetainedAt time.Time
}

// RetainedInstance is a failed candidate a target keeps until it is retired.
// HasOrdinal is false for an element recorded before ordinals were kept.
type RetainedInstance struct {
	Revision, Operation work.ID
	Ordinal             uint64
	HasOrdinal          bool
}
