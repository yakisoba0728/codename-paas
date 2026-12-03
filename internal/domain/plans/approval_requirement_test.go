package plans

import (
	"errors"
	"testing"

	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/platform/errcode"
)

func TestApproverRequiresFreshMFA(t *testing.T) {
	for _, requirement := range []policy.Requirement{policy.None, policy.Approval, policy.ApprovalOrConfirmation} {
		if err := requireApprovalMFA(requirement); !errors.Is(err, errcode.AUTH002) {
			t.Errorf("approval accepted with requirement %v: %v", requirement, err)
		}
	}
	if err := requireApprovalMFA(policy.FreshMFA); err != nil {
		t.Fatal(err)
	}
}
