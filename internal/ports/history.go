package ports

import (
	"context"
	"encoding/json"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

type HistoryReader interface {
	ReadHistory(context.Context, HistoryQuery) ([]HistoryRecord, error)
}

type HistoryQuery struct {
	Scope                                 model.ScopeRef
	Kind, ScopeFilter, Filter, BeforeKind string
	Application, Target                   work.ID
	Phases                                []string
	From, Until                           time.Time
	Before                                time.Time
	BeforeID, BeforeOrg                   work.ID
	Limit                                 int32
}

type HistoryRecord struct {
	ID, Actor, Request, Plan, Project, Environment work.ID
	At, RevokedAt                                  time.Time
	Action, Result, Kind, Source                   string
	Scopes                                         []string
	Payload                                        json.RawMessage
	Operation                                      ReleaseOperation
}
