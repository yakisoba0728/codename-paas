package observability

import (
	"slices"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

type EventType string

const (
	OperationQueued    EventType = "example.codename.operation.queued"
	OperationSucceeded EventType = "example.codename.operation.succeeded"
	OperationFailed    EventType = "example.codename.operation.failed"
	OperationCancelled EventType = "example.codename.operation.cancelled"
)

// OperationEvent records a committed lifecycle change independently of delivery.
type OperationEvent struct {
	id        work.ID
	scope     model.ScopeRef
	operation work.ID
	kind      EventType
	at        time.Time
}

func NewOperationEvent(id work.ID, scope model.ScopeRef, operation work.ID, at time.Time, phase model.OperationPhase) (OperationEvent, error) {
	kind := operationEvents[phase]
	if id == (work.ID{}) || operation == (work.ID{}) || !validEventScope(scope) ||
		at.IsZero() || !validTime(at.UTC()) || kind == "" {
		return OperationEvent{}, ErrInvalidRequest
	}
	return OperationEvent{id: id, scope: scope, operation: operation, kind: kind, at: at.UTC()}, nil
}

func (e OperationEvent) ID() work.ID           { return e.id }
func (e OperationEvent) Scope() model.ScopeRef { return e.scope }
func (e OperationEvent) Type() EventType       { return e.kind }
func (e OperationEvent) At() time.Time         { return e.at }
func (e OperationEvent) Operation() work.ID    { return e.operation }

var operationEvents = map[model.OperationPhase]EventType{
	model.OperationQueued:    OperationQueued,
	model.OperationSucceeded: OperationSucceeded,
	model.OperationFailed:    OperationFailed,
	model.OperationCancelled: OperationCancelled,
}

type Subscription struct {
	Destination work.ID
	Scope       model.ScopeRef
	EventTypes  []EventType
}

type Notification struct {
	Destination work.ID    `json:"-"`
	Payload     CloudEvent `json:"payload"`
}

type CloudEvent struct {
	SpecVersion string    `json:"specversion"`
	ID          work.ID   `json:"id"`
	Source      string    `json:"source"`
	Type        EventType `json:"type"`
	Time        time.Time `json:"time"`
	Data        EventData `json:"data"`
}

type EventData struct {
	SubjectRef   EventSubject `json:"subjectRef"`
	OperationRef work.ID      `json:"operationRef"`
}

type EventSubject struct {
	Kind string  `json:"kind"`
	UID  work.ID `json:"uid"`
}

// NotificationFor projects only registered lifecycle facts to a configured destination.
func NotificationFor(event OperationEvent, subscription Subscription) (Notification, bool) {
	if event.kind == "" || subscription.Destination == (work.ID{}) || !validEventScope(subscription.Scope) ||
		len(subscription.EventTypes) > 32 || !slices.Contains(subscription.EventTypes, event.kind) ||
		!covers(subscription.Scope, event.scope) {
		return Notification{}, false
	}
	return Notification{Destination: subscription.Destination, Payload: CloudEvent{
		SpecVersion: "1.0", ID: event.id, Source: "/api/v1/operations/" + event.operation.String(),
		Type: event.kind, Time: event.at,
		Data: EventData{SubjectRef: EventSubject{Kind: "Operation", UID: event.operation}, OperationRef: event.operation},
	}}, true
}

func validEventScope(scope model.ScopeRef) bool {
	var zero work.ID
	return scope.InstallationID != zero && scope.OrganizationID != zero &&
		(scope.EnvironmentID == zero || scope.ProjectID != zero)
}

func covers(parent, child model.ScopeRef) bool {
	var zero work.ID
	return parent.InstallationID == child.InstallationID && parent.OrganizationID == child.OrganizationID &&
		(parent.ProjectID == zero || parent.ProjectID == child.ProjectID) &&
		(parent.EnvironmentID == zero || parent.EnvironmentID == child.EnvironmentID)
}
