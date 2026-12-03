package rest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type probeReader struct {
	ports.BackupReader
	scope ports.TenantScope
	rows  []ports.BackupDestinationRecord
	err   error
}

func (r probeReader) BackupScope(context.Context, ports.Principal) (ports.TenantScope, error) {
	return r.scope, nil
}

func (r probeReader) BackupDestinations(context.Context, ports.BackupResourceQuery) ([]ports.BackupDestinationRecord, error) {
	return r.rows, r.err
}

func TestVerifyBackupDestination(t *testing.T) {
	actor, err := model.NewSubject(model.SubjectID{1}, model.SubjectHuman)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := model.NewTenantScope(actor, work.ScopeOrganization, model.ScopeRef{
		InstallationID: work.ID{2}, OrganizationID: work.ID{3},
	})
	if err != nil {
		t.Fatal(err)
	}
	target := work.ID{4}
	id := model.RequestID{5}
	ctx := ports.WithRequestID(context.WithValue(t.Context(), principalKey{}, actor), id)
	at := time.Now().UTC()
	record := ports.BackupDestinationRecord{BackupResourceMeta: ports.BackupResourceMeta{ID: target, Generation: 8}}
	for _, tc := range []struct {
		name   string
		reader probeReader
		target server.UID
		error  error
		status server.ConditionStatus
	}{
		{"verified", probeReader{scope: scope, rows: []ports.BackupDestinationRecord{record}}, server.UID(target), nil, server.ConditionStatusTrue},
		{"failed probe", probeReader{scope: scope, rows: []ports.BackupDestinationRecord{record}}, server.UID(target), nil, server.ConditionStatusFalse},
		{"denied", probeReader{scope: scope, err: errcode.AUTH002}, server.UID(target), errcode.RES001, ""},
		{"missing", probeReader{scope: scope}, server.UID(target), errcode.RES001, ""},
		{"invalid", probeReader{scope: scope}, server.UID{}, errcode.REQ001, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handled := false
			s := strictServer{deps: Dependencies{
				BackupResources: &BackupResources{Reader: tc.reader},
				BackupDestinationVerifier: func(_ context.Context, probe ports.BackupProbe) (ports.BackupProbeResult, error) {
					handled = true
					if probe.Destination != target || probe.Organization != scope.Ref().OrganizationID ||
						probe.Generation != 8 || probe.Request != id || probe.Subject != actor.ID() {
						t.Fatalf("probe was not bound to the reviewed destination: %+v", probe)
					}
					return ports.BackupProbeResult{CheckedAt: at, Reachable: tc.status == server.ConditionStatusTrue}, nil
				},
			}}
			out, err := s.verifyBackupDestination(ctx, server.VerifyBackupDestinationRequestObject{TargetId: tc.target})
			if !errors.Is(err, tc.error) || handled != (tc.error == nil) {
				t.Fatalf("unexpected probe dispatch or error: %v, %v", handled, err)
			}
			if err == nil {
				verification := out.(server.VerifyBackupDestination200JSONResponse)
				if !verification.CheckedAt.Equal(at) || len(verification.Conditions) != 1 || verification.Conditions[0].Status != tc.status {
					t.Fatalf("incorrect verification: %+v", verification)
				}
			}
		})
	}
}
