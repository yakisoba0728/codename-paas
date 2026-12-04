package signer

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/domain/trust"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestCredentialExpiryAtAcceptanceRequiresManagedOrigin(t *testing.T) {
	subject, err := model.NewSubject(model.SubjectID(work.ID{1}), model.SubjectAutomation)
	if err != nil {
		t.Fatal(err)
	}
	principal := CurrentPrincipal{
		Writer: trust.API, Subject: subject, CredentialID: work.ID{2},
		Allowed: true, PolicyGeneration: 1, ExpiryCheckedAtAcceptance: true,
	}
	approval := WorkApproval{Origin: Managed, CredentialID: principal.CredentialID}
	approval.Operation.Authorization.Subject = subject
	approval.Operation.Authorization.PolicyGeneration = principal.PolicyGeneration

	now := time.Unix(100, 0)
	if !principal.allows(approval, now) {
		t.Fatal("managed work with the accepted expiry policy was refused")
	}
	approval.Origin = Trigger
	if principal.allows(approval, now) {
		t.Fatal("non-managed work with missing credential expiry was allowed")
	}
}
