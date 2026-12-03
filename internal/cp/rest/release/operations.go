package release

import (
	"github.com/codename-dev/codename/internal/cp/rest/internal/representation"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func operationView(row ports.ReleaseOperation) (server.Operation, error) {
	op := row.Operation
	body := server.Operation{
		ApiVersion: server.CodenameExamplev1alpha1, Kind: "Operation",
		Metadata: scopedMetadata(op.Scope, work.ID(op.ID), row.CreatedAt, ""),
		Spec: server.OperationSpec{PlanRef: new(server.UID(op.PlanID)),
			SubjectRef: server.SubjectRef{Uid: server.UID(row.Subject), Kind: server.SubjectRefKind(row.SubjectKind)},
			Type:       string(op.Action)},
		Status: &server.OperationStatus{
			Conditions: []server.Condition{}, Phase: server.OperationPhase(op.Status.Phase),
			ReleaseRef: optionalID(row.Release), FailureClass: row.Failure,
		},
	}
	if op.Status.Reason != "" {
		body.Status.Reason = new(server.OperationStatusReason(op.Status.Reason))
	}
	if row.FinishedAt != nil {
		body.Metadata.UpdatedAt = *row.FinishedAt
	}
	var err error
	body.Metadata.ResourceVersion, err = representation.Version(body)
	return body, err
}
