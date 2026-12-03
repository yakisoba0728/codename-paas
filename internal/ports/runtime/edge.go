package runtime

import (
	"slices"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
)

// EdgeRoute is the approved intent carried by an authenticated edge action.
type EdgeRoute struct {
	intent RouteIntent
}

func NewEdgeRoute(intent RouteIntent) (EdgeRoute, error) {
	if !ValidResource(intent.Resource) || !validate.ApplicationHostname(string(intent.Hostname)) ||
		len(intent.Backends) == 0 || len(intent.Backends) > 128 {
		return EdgeRoute{}, errcode.ROUTE002
	}
	intent.Backends = slices.Clone(intent.Backends)
	return EdgeRoute{intent: intent}, nil
}

func (a EdgeRoute) Kind() work.ActionKind {
	if a.intent.Resource.ID == (ID{}) {
		return 0
	}
	return work.ActionApplyRoute
}

func (a EdgeRoute) Resource() ResourceRef { return a.intent.Resource }

func (a EdgeRoute) RouteIntent() RouteIntent {
	intent := a.intent
	intent.Backends = slices.Clone(intent.Backends)
	return intent
}
