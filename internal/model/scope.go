// Package model defines domain values shared at application boundaries.
package model

import (
	"errors"

	"github.com/codename-dev/codename/internal/platform/work"
)

type SubjectID work.ID
type RequestID work.ID
type PlanID work.ID
type OperationID work.ID
type ChallengeID work.ID

var ErrInvalidScope = errors.New("invalid scope")

type SubjectKind uint8

const (
	SubjectHuman SubjectKind = iota + 1
	SubjectAutomation
	SubjectSystem
)

type Subject struct {
	id   SubjectID
	kind SubjectKind
}

func NewSubject(id SubjectID, kind SubjectKind) (Subject, error) {
	if id == (SubjectID{}) || kind < SubjectHuman || kind > SubjectSystem {
		return Subject{}, ErrInvalidScope
	}
	return Subject{id: id, kind: kind}, nil
}

func (s Subject) ID() SubjectID     { return s.id }
func (s Subject) Kind() SubjectKind { return s.kind }
func (s Subject) Valid() bool       { return s.id != (SubjectID{}) && s.kind != 0 }

type ScopeRef struct {
	InstallationID work.ID
	OrganizationID work.ID
	ProjectID      work.ID
	EnvironmentID  work.ID
}

type TenantScope struct {
	ref     ScopeRef
	kind    work.ScopeKind
	subject Subject
}

// NewTenantScope seals the parent chain selected by the identity and policy boundary.
func NewTenantScope(subject Subject, kind work.ScopeKind, ref ScopeRef) (TenantScope, error) {
	if !subject.Valid() || ref.InstallationID == (work.ID{}) || ref.OrganizationID == (work.ID{}) {
		return TenantScope{}, ErrInvalidScope
	}
	var noID work.ID
	switch kind {
	case work.ScopeInstallation:
		return TenantScope{}, ErrInvalidScope
	case work.ScopeOrganization:
		if ref.ProjectID != noID || ref.EnvironmentID != noID {
			return TenantScope{}, ErrInvalidScope
		}
	case work.ScopeProject:
		if ref.ProjectID == noID || ref.EnvironmentID != noID {
			return TenantScope{}, ErrInvalidScope
		}
	case work.ScopeEnvironment:
		if ref.ProjectID == noID || ref.EnvironmentID == noID {
			return TenantScope{}, ErrInvalidScope
		}
	default:
		return TenantScope{}, ErrInvalidScope
	}
	return TenantScope{ref: ref, kind: kind, subject: subject}, nil
}

func (s TenantScope) Ref() ScopeRef        { return s.ref }
func (s TenantScope) Kind() work.ScopeKind { return s.kind }
func (s TenantScope) Subject() Subject     { return s.subject }
func (s TenantScope) Valid() bool          { return s.kind != 0 && s.subject.Valid() }

type InstallPurpose uint8

const (
	InstallBootstrap InstallPurpose = iota + 1
	InstallTrust
	InstallRecovery
	InstallUpgrade
)

type InstallAction struct {
	id      work.ID
	subject Subject
	purpose InstallPurpose
}

// NewInstallAction is used with the installation identity established by the caller.
func NewInstallAction(id work.ID, subject Subject, purpose InstallPurpose) (InstallAction, error) {
	if id == (work.ID{}) || !subject.Valid() || purpose < InstallBootstrap || purpose > InstallUpgrade {
		return InstallAction{}, ErrInvalidScope
	}
	return InstallAction{id: id, subject: subject, purpose: purpose}, nil
}

func (a InstallAction) InstallationID() work.ID { return a.id }
func (a InstallAction) Subject() Subject        { return a.subject }
func (a InstallAction) Purpose() InstallPurpose { return a.purpose }
func (a InstallAction) Valid() bool             { return a.purpose != 0 && a.subject.Valid() }
