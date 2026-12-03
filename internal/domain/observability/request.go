package observability

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	NDJSONContentType = "application/x-ndjson"
	MaxRecordBytes    = 32 * 1024
	MaxRecords        = 1000
	MaxDuration       = 5 * time.Minute
	Heartbeat         = 15 * time.Second
	maxWindow         = 24 * time.Hour
	defaultWindow     = 15 * time.Minute
)

var (
	ErrInvalidRequest = errors.New("invalid stream request")
	ErrInvalidCursor  = errors.New("invalid stream cursor")
	ErrSource         = errors.New("stream source unavailable")
	ErrRetention      = errors.New("stream position outside retention")
	ErrComplete       = errors.New("operation stream complete")
)

type ExpiredCursor struct {
	FirstAvailable string
}

func (*ExpiredCursor) Error() string { return errcode.STREAM001.Error() }
func (*ExpiredCursor) Unwrap() error { return errcode.STREAM001 }

type Target struct {
	Scope       model.ScopeRef
	Application work.ID
	Operation   work.ID
	Release     work.ID
	Service     string
}

type Request struct {
	Tenant      model.TenantScope
	AccessID    work.ID
	Target      Target
	IncludeLogs bool
	Follow      bool
	From        time.Time
	Until       time.Time
	Limit       int
	Cursor      string
}

type Permission string

const (
	ReadLogs       Permission = "logs:read"
	ReadOperations Permission = "operations:read"
)

// Authorizer checks current policy and credential state for the requested target.
type Authorizer interface {
	Authorize(context.Context, model.TenantScope, work.ID, Permission, Target) error
}

type Filter struct {
	Target      Target
	IncludeLogs bool
	From        time.Time
	Until       time.Time
}

type Bounds struct {
	// Floor is the position immediately before the first retained record.
	Floor uint64
	Head  uint64
}

// Source supplies ordered committed records from one stable position space.
// Next returns io.EOF when no matching record is currently available and
// ErrRetention when after fell behind Floor. Calls must honor cancellation.
type Source interface {
	Bounds(context.Context, Filter) (Bounds, error)
	Next(ctx context.Context, filter Filter, after, through uint64) (Item, error)
}

func (r Request) valid() bool {
	t := r.Target
	return r.Tenant.Valid() && r.AccessID != (work.ID{}) && t.Scope == r.Tenant.Ref() &&
		(t.Application != (work.ID{}) || t.Operation != (work.ID{})) &&
		(!r.logs() || (t.Application != (work.ID{}) && t.Scope.EnvironmentID != (work.ID{}))) &&
		(t.Operation != (work.ID{}) || !r.IncludeLogs) &&
		serviceName(t.Service) && validTime(r.From) && validTime(r.Until) &&
		r.Limit >= 0 && r.Limit <= MaxRecords
}

func (r Request) logs() bool { return r.Target.Operation == (work.ID{}) || r.IncludeLogs }

func (r Request) filter(anchor time.Time) (Filter, error) {
	from, until := r.From.UTC(), r.Until.UTC()
	if from.IsZero() {
		end := anchor
		if !until.IsZero() {
			end = until
		}
		from = end.Add(-defaultWindow)
	}
	if until.IsZero() && !r.Follow {
		until = anchor
	}
	end := until
	if end.IsZero() {
		end = anchor
	}
	if !validTime(from) || !from.Before(end) || end.After(anchor) || end.Sub(from) > maxWindow {
		return Filter{}, ErrInvalidRequest
	}
	return Filter{Target: r.Target, IncludeLogs: r.logs(), From: from, Until: until}, nil
}

func (r Request) authorize(ctx context.Context, policy Authorizer) error {
	if r.Target.Operation != (work.ID{}) {
		if err := policy.Authorize(ctx, r.Tenant, r.AccessID, ReadOperations, r.Target); err != nil {
			return err
		}
	}
	if r.logs() {
		return policy.Authorize(ctx, r.Tenant, r.AccessID, ReadLogs, r.Target)
	}
	return nil
}

func serviceName(name string) bool {
	if name == "" {
		return true
	}
	canonical, err := validate.DNSName(name)
	return err == nil && len(name) <= 63 && canonical == name && !strings.Contains(name, ".")
}

func validTime(t time.Time) bool { return t.Year() >= 1 && t.Year() <= 9999 }

func accessError(err error) error {
	switch {
	case errors.Is(err, errcode.AUTH001):
		return errcode.AUTH001
	case errors.Is(err, errcode.AUTH002):
		return errcode.AUTH002
	default:
		return ErrSource
	}
}
