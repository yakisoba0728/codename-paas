package observability

import (
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	maxRawText = 64 * 1024
	// JSON escaping can expand one input byte to six output bytes.
	textBudget = (MaxRecordBytes - 1024) / 6
)

type LogKind string

const (
	BuildLog   LogKind = "build"
	RuntimeLog LogKind = "runtime"
)

type GapReason string

const (
	RetentionGap GapReason = "retention"
	SpoolGap     GapReason = "spool-limit"
	UpstreamGap  GapReason = "upstream-gap"
)

// Item is a typed entry supplied by the committed history adapter.
type Item struct {
	position uint64
	target   Target
	at       time.Time
	body     record
}

func (i Item) Position() uint64 { return i.position }
func (i Item) Target() Target   { return i.target }
func (i Item) At() time.Time    { return i.at }

type record struct {
	Kind         string               `json:"kind"`
	At           time.Time            `json:"at"`
	Cursor       string               `json:"cursor,omitempty"`
	Entry        *untrustedBlock      `json:"entry,omitempty"`
	Service      string               `json:"service,omitempty"`
	OperationRef *work.ID             `json:"operationRef,omitempty"`
	Stream       LogKind              `json:"stream,omitempty"`
	Phase        model.OperationPhase `json:"phase,omitempty"`
	Step         *uint32              `json:"step,omitempty"`
	Reason       string               `json:"reason,omitempty"`
}

type untrustedBlock struct {
	Untrusted bool   `json:"untrusted"`
	Source    string `json:"source"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated"`
}

// Records applies credential filtering before logs enter history.
type Records struct{ Redactor redact.Redactor }

// Log accepts complete text or a sanitized fragment from an upstream spool.
func (r Records) Log(position uint64, target Target, at time.Time, kind LogKind, text string, truncated bool) (Item, error) {
	if target.Application == (work.ID{}) || !serviceName(target.Service) || (kind != BuildLog && kind != RuntimeLog) {
		return Item{}, ErrInvalidRequest
	}
	entry := &untrustedBlock{Untrusted: true, Source: string(kind), Truncated: true}
	if len(text) <= maxRawText && utf8.ValidString(text) {
		safe := r.Redactor.Text(text, maxRawText)
		entry.Text = r.Redactor.Text(safe, textBudget)
		entry.Truncated = truncated || len(safe) > len(entry.Text) && entry.Text != redact.Mask
	}
	service := target.Service
	if r.Redactor.Text(service, 63) != service {
		service = ""
	}
	return newItem(position, target, at, record{Kind: "log", Entry: entry, Service: service,
		OperationRef: optionalID(target.Operation), Stream: kind})
}

func (Records) Progress(position uint64, target Target, at time.Time, phase model.OperationPhase, step *uint32) (Item, error) {
	if target.Operation == (work.ID{}) || !phase.Valid() {
		return Item{}, ErrInvalidRequest
	}
	if step != nil {
		value := *step
		step = &value
	}
	return newItem(position, target, at, record{Kind: "progress", Phase: phase,
		OperationRef: optionalID(target.Operation), Step: step})
}

func (Records) Gap(position uint64, target Target, at time.Time, reason GapReason) (Item, error) {
	if reason != RetentionGap && reason != SpoolGap && reason != UpstreamGap {
		return Item{}, ErrInvalidRequest
	}
	return newItem(position, target, at, record{Kind: "gap", Reason: string(reason)})
}

func newItem(position uint64, target Target, at time.Time, body record) (Item, error) {
	if position == 0 || at.IsZero() || !validTime(at.UTC()) || !serviceName(target.Service) {
		return Item{}, ErrInvalidRequest
	}
	return Item{position: position, target: target, at: at.UTC(), body: body}, nil
}

func optionalID(value work.ID) *work.ID {
	if value == (work.ID{}) {
		return nil
	}
	return &value
}

func matchesFilter(f Filter, item Item) bool {
	t, row := f.Target, item.target
	return row.Scope == t.Scope &&
		(t.Application == (work.ID{}) || row.Application == t.Application) &&
		(t.Operation == (work.ID{}) || row.Operation == t.Operation) &&
		(t.Release == (work.ID{}) || row.Release == t.Release) &&
		(t.Service == "" || row.Service == t.Service) &&
		!item.at.Before(f.From) && (f.Until.IsZero() || item.at.Before(f.Until)) &&
		allowsRecord(f, item.body.Kind)
}

func allowsRecord(f Filter, kind string) bool {
	switch kind {
	case "log":
		return f.IncludeLogs
	case "progress":
		return f.Target.Operation != (work.ID{})
	case "gap":
		return f.IncludeLogs
	default:
		return false
	}
}

func (r record) line() ([]byte, error) {
	data, err := json.Marshal(r)
	if err != nil || len(data) >= MaxRecordBytes {
		return nil, ErrSource
	}
	return append(data, '\n'), nil
}
