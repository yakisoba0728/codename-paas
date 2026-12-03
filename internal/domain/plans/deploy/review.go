// Package deploy binds reviewed deployment effects to the common plan transaction.
package deploy

import (
	"crypto/sha256"
	"encoding/json"
	"slices"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	Action            model.Action = "planAppDeploy"
	ScaleAction       model.Action = "planAppScale"
	ResolveHeldAction model.Action = "planResolveHeldOperation"
)

type RouteVersion struct {
	Generation work.Generation
	Public     bool
}

// Vector contains version metadata only. Secret values and configuration contents
// stay in their respective stores.
type Vector struct {
	Source  work.Generation
	Image   work.Digest
	Config  work.Generation
	Secrets map[work.ID]work.Generation
	Routes  map[work.ID]RouteVersion
}

type Stage string

const (
	Resolve        Stage = "Resolve"
	Build          Stage = "Build"
	Publish        Stage = "Publish"
	Prepare        Stage = "Prepare"
	ReleaseCommand Stage = "ReleaseCommand"
	Verify         Stage = "Verify"
	Shift          Stage = "Shift"
	Drain          Stage = "Drain"
	Restart        Stage = "Restart"
)

type Step struct {
	Stage Stage
	// EffectDigest identifies the resolved effect, including its target and arguments.
	EffectDigest          work.Digest
	Irreversible          bool
	ChangesPublicExposure bool
	MayLoseData           bool
	Interrupts            bool `json:",omitempty"`
}

type RatedStep struct {
	Step
	Risk model.Risk
}

type Component string

const (
	Source Component = "source"
	Image  Component = "image"
	Config Component = "config"
	Secret Component = "secret-version"
	Route  Component = "route"
)

type ChangeKind string

const (
	Added    ChangeKind = "add"
	Replaced ChangeKind = "replace"
	Removed  ChangeKind = "remove"
)

type Change struct {
	Component Component
	Reference work.ID
	Kind      ChangeKind
}

type Review struct {
	Base         Vector
	Desired      Vector
	Changes      []Change
	Steps        []RatedStep
	Risk         model.Risk
	Irreversible bool
}

func Analyze(base, desired Vector, steps []Step) (Review, error) {
	if len(steps) == 0 || len(steps) > 500 || !validVector(base) || !validVector(desired) {
		return Review{}, errcode.REQ006
	}
	base, desired = normalize(base), normalize(desired)
	rule, _ := policy.Lookup(Action)
	review := Review{Base: base, Desired: desired, Risk: rule.Risk, Changes: diff(base, desired)}
	if len(review.Changes) > 500 {
		return Review{}, errcode.REQ006
	}
	publicRoutes := publicRoutesChanged(base, desired)
	var routeEffect bool
	for _, step := range steps {
		rated := rate(step, publicRoutes)
		routeEffect = routeEffect || rated.ChangesPublicExposure
		if rated.Risk == "" || step.EffectDigest == (work.Digest{}) {
			return Review{}, errcode.REQ006
		}
		review.Steps = append(review.Steps, rated)
		if policy.RiskRank(rated.Risk) > policy.RiskRank(review.Risk) {
			review.Risk = rated.Risk
		}
		review.Irreversible = review.Irreversible || step.Irreversible
	}
	// A route change may be embedded in another runtime effect.
	if publicRoutes && !routeEffect {
		return Review{}, errcode.REQ006
	}
	return review, nil
}

func rate(step Step, publicRoutes bool) RatedStep {
	step.ChangesPublicExposure = step.ChangesPublicExposure || (step.Stage == Shift && publicRoutes)
	return RatedStep{Step: step, Risk: classify(step)}
}

func classify(step Step) model.Risk {
	var risk model.Risk
	switch step.Stage {
	case Resolve, Verify:
		risk = model.RiskSafe
	case Restart:
		risk = model.RiskSafe
		if step.Interrupts {
			risk = model.RiskChange
		}
	case Build, Publish, Prepare, Shift, Drain:
		risk = model.RiskChange
	case ReleaseCommand:
		risk = model.RiskSensitive
	default:
		return ""
	}
	switch {
	case step.Irreversible || step.MayLoseData:
		return model.RiskDestructive
	case step.ChangesPublicExposure:
		return model.RiskSensitive
	default:
		return risk
	}
}

func validVector(vector Vector) bool {
	for id, version := range vector.Secrets {
		if id == (work.ID{}) || version == 0 {
			return false
		}
	}
	for id, route := range vector.Routes {
		if id == (work.ID{}) || route.Generation == 0 {
			return false
		}
	}
	return true
}

func normalize(vector Vector) Vector {
	return Vector{
		Source: vector.Source, Image: vector.Image, Config: vector.Config,
		Secrets: cloneNonempty(vector.Secrets), Routes: cloneNonempty(vector.Routes),
	}
}

func cloneNonempty[V any](versions map[work.ID]V) map[work.ID]V {
	if len(versions) == 0 {
		return nil
	}
	copy := make(map[work.ID]V, len(versions))
	for id, value := range versions {
		copy[id] = value
	}
	return copy
}

func diff(base, desired Vector) []Change {
	var changes []Change
	changes = appendScalarChange(changes, Source, base.Source, desired.Source)
	changes = appendScalarChange(changes, Image, base.Image, desired.Image)
	changes = appendScalarChange(changes, Config, base.Config, desired.Config)
	changes = append(changes, changedReferences(Secret, base.Secrets, desired.Secrets)...)
	return append(changes, changedReferences(Route, base.Routes, desired.Routes)...)
}

func appendScalarChange[V comparable](changes []Change, component Component, before, after V) []Change {
	if before == after {
		return changes
	}
	var zero V
	kind := Replaced
	switch {
	case before == zero:
		kind = Added
	case after == zero:
		kind = Removed
	}
	return append(changes, Change{Component: component, Kind: kind})
}

func changedReferences[V comparable](component Component, base, desired map[work.ID]V) []Change {
	var changes []Change
	for id, version := range base {
		current, exists := desired[id]
		switch {
		case !exists:
			changes = append(changes, Change{Component: component, Reference: id, Kind: Removed})
		case version != current:
			changes = append(changes, Change{Component: component, Reference: id, Kind: Replaced})
		}
	}
	for id := range desired {
		if _, exists := base[id]; !exists {
			changes = append(changes, Change{Component: component, Reference: id, Kind: Added})
		}
	}
	slices.SortFunc(changes, func(a, b Change) int {
		return slices.Compare(a.Reference[:], b.Reference[:])
	})
	return changes
}

func publicRoutesChanged(base, desired Vector) bool {
	for id, route := range base.Routes {
		if next := desired.Routes[id]; route.Public && next != route {
			return true
		}
	}
	for id, route := range desired.Routes {
		if route.Public && base.Routes[id] != route {
			return true
		}
	}
	return false
}

func (r Review) Digest() (work.Digest, error) {
	return digest("deploy-review", r)
}

func digest(purpose string, value any) (work.Digest, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return work.Digest{}, errcode.New(errcode.PLATFORM001, err)
	}
	return sha256.Sum256(slices.Concat([]byte("codename/"+purpose+"/v1\x00"), data)), nil
}
