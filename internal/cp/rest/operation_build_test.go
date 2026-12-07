package rest

import (
	"testing"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestOperationBuildProblemsUseRecordedCode(t *testing.T) {
	id := work.ID{6: 0x40, 8: 0x80, 15: 1}
	for _, tc := range []struct {
		class          string
		recorded, want errcode.Code
	}{
		{"user_build", errcode.BUILD001, errcode.BUILD001},
		{"resource", errcode.BUILD002, errcode.BUILD002},
		{"resource", "", errcode.RUN002},
	} {
		body, err := operationResponse(OperationView{Operation: ports.Operation{ID: model.OperationID(id),
			Status: model.PhaseChange{Phase: model.OperationFailed}}, Subject: id, SubjectKind: "Operation",
			FailureCode: tc.recorded, FailureClass: tc.class}, model.RequestID(id))
		if err != nil {
			t.Fatal(err)
		}
		p := body.Status.Problem
		if p == nil || p.Code != string(tc.want) || p.Status != 422 || p.Retryable || p.OperationRef == nil ||
			work.ID(*p.OperationRef) != id || p.Detail != p.Title || *body.Status.FailureClass != tc.class {
			t.Fatalf("operation problem for %s = %+v", tc.want, p)
		}
		if tc.recorded != "" && (p.Remedies == nil || len(*p.Remedies) != 1 || (*p.Remedies)[0].Action != "fixInput") {
			t.Fatalf("build remedies = %+v", p.Remedies)
		}
	}
	for _, code := range []errcode.Code{errcode.BUILD001, errcode.BUILD002} {
		p, err := errcode.ToProblem(code, id.String())
		if err != nil || p.Code != errcode.PLATFORM001 || p.Status != 500 {
			t.Fatalf("HTTP fallback for %s = %+v, %v", code, p, err)
		}
	}
}

// A rollout whose candidate missed its readiness deadline on its own unready
// reports reads as Failed with user_health and no problem body: no stable code
// established the failure (E2E-06 ruling R-2·R-3).
func TestOperationUserHealthFailureHasNoProblem(t *testing.T) {
	id := work.ID{6: 0x40, 8: 0x80, 15: 2}
	body, err := operationResponse(OperationView{Operation: ports.Operation{ID: model.OperationID(id),
		Status: model.PhaseChange{Phase: model.OperationFailed}}, Subject: id, SubjectKind: "Operation",
		FailureClass: model.FailureUserHealth}, model.RequestID(id))
	if err != nil {
		t.Fatal(err)
	}
	if body.Status == nil || body.Status.Phase != "Failed" || body.Status.FailureClass == nil ||
		*body.Status.FailureClass != "user_health" || body.Status.Problem != nil {
		t.Fatalf("user health failure = %+v", body.Status)
	}
}
