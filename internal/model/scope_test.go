package model

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
)

func TestScopeRequiresVerifiedSubjectAndParents(t *testing.T) {
	subject, err := NewSubject(SubjectID{1}, SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	s := ScopeRef{InstallationID: work.ID{2}, OrganizationID: work.ID{3}, EnvironmentID: work.ID{4}}
	for _, kind := range []work.ScopeKind{work.ScopeEnvironment, work.ScopeOrganization, work.ScopeProject, work.ScopeInstallation, 255} {
		if _, err := NewTenantScope(subject, kind, s); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("invalid scope accepted for kind %d", kind)
		}
	}
	s.ProjectID = work.ID{5}
	if _, err := NewTenantScope(Subject{}, work.ScopeEnvironment, s); !errors.Is(err, ErrInvalidScope) {
		t.Fatal("scope accepted without a subject")
	}
	scope, err := NewTenantScope(subject, work.ScopeEnvironment, s)
	if err != nil || !scope.Valid() || scope.Subject() != subject || scope.Ref() != s {
		t.Fatalf("environment scope binding failed: %v", err)
	}
	snapshot := scope.Ref()
	snapshot.OrganizationID = work.ID{6}
	if scope.Ref() == snapshot {
		t.Fatal("changing the snapshot changed the original scope")
	}
}
