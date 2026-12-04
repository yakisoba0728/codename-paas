// Package policy evaluates trusted grants against the operation catalog.
package policy

import (
	"context"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type Credential uint8

const (
	Human Credential = iota + 1
	PAT
	CI
	AI
	System
)

type Access struct {
	Subject     ports.Principal
	Scope       model.ScopeRef
	Target      work.ID
	Credential  Credential
	Permissions []string
	Tools       []string
	MaxRisk     model.Risk
	Generation  work.Generation

	MFA                    bool
	Revoked                bool
	AIWriteDisabled        bool
	AllowUnprotectedChange bool
	// Nil leaves the decision to callers that do not load persisted policy.
	ConfirmationRisks []model.Risk
}

type Source interface {
	Access(context.Context, ports.Principal, ports.ScopedResource) (Access, error)
}

type Authorizer struct{ source Source }

var _ ports.Authorizer = Authorizer{}

func New(source Source) Authorizer { return Authorizer{source: source} }

type Requirement uint8

const (
	None Requirement = iota
	Approval
	ApprovalOrConfirmation
	FreshMFA
	ApprovalWithFreshMFA
)

type Rule struct {
	CompletesOnApply bool
	RequiresApproval bool
	Permission       string
	Toolsets         []string
	Risk             model.Risk
}

func Lookup(action model.Action) (Rule, bool) {
	rule, ok := catalog[action]
	rule.Toolsets = slices.Clone(rule.Toolsets)
	return rule, ok
}

func RiskRank(risk model.Risk) int {
	switch risk {
	case model.RiskRead:
		return 1
	case model.RiskSafe:
		return 2
	case model.RiskChange:
		return 3
	case model.RiskSensitive:
		return 4
	case model.RiskDestructive:
		return 5
	default:
		return 0
	}
}

func Contains(parent, child model.ScopeRef) bool {
	return ValidScope(parent) && ValidScope(child) &&
		parent.InstallationID == child.InstallationID &&
		(parent.OrganizationID == (work.ID{}) || parent.OrganizationID == child.OrganizationID) &&
		(parent.ProjectID == (work.ID{}) || parent.ProjectID == child.ProjectID) &&
		(parent.EnvironmentID == (work.ID{}) || parent.EnvironmentID == child.EnvironmentID)
}

func ValidScope(scope model.ScopeRef) bool {
	var zero work.ID
	return scope.InstallationID != zero &&
		(scope.ProjectID == zero || scope.OrganizationID != zero) &&
		(scope.EnvironmentID == zero || scope.ProjectID != zero)
}

func OrganizationWide(scope model.ScopeRef, target work.ID) bool {
	return scope.OrganizationID != (work.ID{}) && scope.ProjectID == (work.ID{}) &&
		scope.EnvironmentID == (work.ID{}) && target == (work.ID{})
}

func (a Access) matches(subject ports.Principal, resource ports.ScopedResource, generation work.Generation) bool {
	return !a.Revoked && subject.Valid() && subject == a.Subject && generation != 0 &&
		a.Generation == generation && Contains(a.Scope, resource.Scope) &&
		(a.Target == (work.ID{}) || a.Target == resource.Resource.ID)
}

// Evaluate returns requirements for the transaction that will accept the mutation.
func Evaluate(a Access, subject ports.Principal, action model.Action, resource ports.ScopedResource, snapshot ports.PolicySnapshot, irreversible bool) (Requirement, error) {
	rule, known := Lookup(action)
	rank := RiskRank(snapshot.Risk)
	if !known || !a.matches(subject, resource, snapshot.Generation) || rank < RiskRank(rule.Risk) ||
		(irreversible && snapshot.Risk != model.RiskDestructive) {
		return None, errcode.AUTH002
	}
	if credentialKind(a.Credential) != subject.Kind() {
		return None, errcode.AUTH002
	}
	switch rule.Permission {
	case "human", "human-mfa", "human-fresh-mfa":
		return humanRequirement(a, rule.Permission, HumanFreshMFA(action, irreversible))
	case "local-operator", "local-setup", "credentials", "login-proof", "github-signed-trigger", "plan-original:read", "plan-original:apply":
		return None, errcode.AUTH002
	}
	if (a.Credential == PAT || a.Credential == CI || a.Credential == AI) && a.Scope.OrganizationID == (work.ID{}) {
		return None, errcode.AUTH002
	}
	if !slices.Contains(a.Permissions, rule.Permission) ||
		(rule.Permission == "audit:read" && !OrganizationWide(a.Scope, a.Target)) {
		return None, errcode.AUTH002
	}
	return evaluateCredential(a, action, rule, snapshot.Risk, irreversible)
}

func evaluateCredential(a Access, action model.Action, rule Rule, risk model.Risk, irreversible bool) (Requirement, error) {
	switch a.Credential {
	case Human:
		if HumanFreshMFA(action, irreversible) {
			return FreshMFA, nil
		}
	case AI:
		requirement, err := aiRequirement(a, rule, risk, irreversible)
		if err == nil && rule.RequiresApproval {
			return Approval, nil
		}
		return requirement, err
	case PAT, CI, System:
		if irreversible || RiskRank(risk) >= RiskRank(model.RiskSensitive) ||
			(a.Credential == CI && (a.Target == (work.ID{}) || !ciAction(action))) {
			return None, errcode.AUTH002
		}
	}
	if rule.RequiresApproval {
		return Approval, nil
	}
	return None, nil
}

func credentialKind(credential Credential) model.SubjectKind {
	switch credential {
	case Human:
		return model.SubjectHuman
	case PAT, CI, AI:
		return model.SubjectAutomation
	case System:
		return model.SubjectSystem
	default:
		return 0
	}
}

func ciAction(action model.Action) bool {
	return action == "planArtifactSubmit" || action == "getOperation"
}

func humanRequirement(a Access, permission string, fresh bool) (Requirement, error) {
	if a.Credential != Human || !slices.Contains(a.Permissions, permission) {
		return None, errcode.AUTH002
	}
	if permission != "human" && !a.MFA {
		return None, errcode.AUTH003
	}
	if fresh {
		return FreshMFA, nil
	}
	return None, nil
}

// HumanFreshMFA reports whether a person must prove fresh MFA to apply a plan of action, by the action's rule and
// the plan's irreversibility. Evaluate requires it on these grounds. A plan boundary can require it for some inputs
// as well (plans.Boundary.RequireFreshMFA).
func HumanFreshMFA(action model.Action, irreversible bool) bool {
	rule, known := Lookup(action)
	switch {
	case !known:
		return false
	case rule.Permission == "human" || rule.Permission == "human-mfa" || rule.Permission == "human-fresh-mfa":
		return rule.Permission == "human-fresh-mfa" || action == "planEnvironmentAIPolicy" || action == model.PlanTransitionAdoption ||
			((action == model.PlanAgentRevoke || model.CheckpointRevocationPlan(action)) && irreversible)
	default:
		return irreversible || rule.RequiresApproval
	}
}

func aiRequirement(a Access, rule Rule, risk model.Risk, irreversible bool) (Requirement, error) {
	if !slices.ContainsFunc(rule.Toolsets, func(tool string) bool { return slices.Contains(a.Tools, tool) }) || RiskRank(risk) > RiskRank(a.MaxRisk) {
		return None, errcode.AI002
	}
	if risk != model.RiskRead && a.AIWriteDisabled {
		return None, errcode.AI001
	}
	switch risk {
	case model.RiskRead, model.RiskSafe:
		return None, nil
	case model.RiskChange:
		if a.AllowUnprotectedChange {
			return None, nil
		}
		return Approval, nil
	case model.RiskSensitive, model.RiskDestructive:
		if irreversible || a.ConfirmationRisks != nil && !slices.Contains(a.ConfirmationRisks, risk) {
			return Approval, nil
		}
		return ApprovalOrConfirmation, nil
	}
	return None, errcode.AUTH002
}

func (a Authorizer) Decide(ctx context.Context, subject ports.Principal, action model.Action, resource ports.ScopedResource, snapshot ports.PolicySnapshot) (ports.Decision, error) {
	if _, known := Lookup(action); !known {
		return denied(errcode.AUTH002), nil
	}
	if a.source == nil {
		return ports.Decision{}, errcode.PLATFORM001
	}
	access, err := a.source.Access(ctx, subject, resource)
	if err != nil {
		return ports.Decision{}, err
	}
	requirement, err := Evaluate(access, subject, action, resource, snapshot, false)
	if err != nil {
		return denied(errcode.Of(err)), nil
	}
	switch requirement {
	case FreshMFA:
		return denied(errcode.AUTH003), nil
	case Approval, ApprovalOrConfirmation, ApprovalWithFreshMFA:
		return denied(errcode.APPROVAL001), nil
	case None:
		return ports.Decision{Allowed: true}, nil
	default:
		return denied(errcode.AUTH002), nil
	}
}

func (a Authorizer) RecheckExecution(ctx context.Context, accepted ports.OperationAuthorization, current ports.ExecutionBoundary) (ports.Decision, error) {
	if accepted.Scope != current.Resource.Scope || accepted.PolicyGeneration != current.Policy.Generation || accepted.PlanDigest == (work.Digest{}) {
		return denied(errcode.PLAN003), nil
	}
	if a.source == nil {
		return ports.Decision{}, errcode.PLATFORM001
	}
	access, err := a.source.Access(ctx, accepted.Subject, current.Resource)
	if err != nil {
		return ports.Decision{}, err
	}
	// Accepted operations already carry transactional approval evidence. Recheck present authority.
	if _, err := Evaluate(access, accepted.Subject, accepted.Action, current.Resource, current.Policy, false); err != nil {
		return denied(errcode.Of(err)), nil
	}
	return ports.Decision{Allowed: true}, nil
}

func denied(code errcode.Code) ports.Decision { return ports.Decision{Code: string(code)} }

func DelegablePermission(permission string) bool {
	for _, rule := range catalog {
		if rule.Permission == permission && rule.Permission != "plan-original:read" && rule.Permission != "plan-original:apply" {
			return strings.ContainsRune(permission, ':')
		}
	}
	return false
}
