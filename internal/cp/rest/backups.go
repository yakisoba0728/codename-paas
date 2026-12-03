package rest

import (
	"context"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/cp/rest/internal/paging"
	"github.com/codename-dev/codename/internal/cp/rest/internal/representation"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type BackupResources struct {
	Reader       ports.BackupReader
	Installation work.ID
	CursorKey    work.Digest
}

func (s *strictServer) getBackup(ctx context.Context, req server.GetBackupRequestObject) (server.GetBackupResponseObject, error) {
	service := s.deps.BackupResources
	view, tag, err := getBackupResource(ctx, service, model.ScopeRef{}, req.BackupId, service.Reader.Backups, backupView)
	return server.GetBackup200JSONResponse{Body: view, Headers: server.GetBackup200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listBackup(ctx context.Context, req server.ListBackupRequestObject) (server.ListBackupResponseObject, error) {
	service := s.deps.BackupResources
	items, next, err := listBackupResources(ctx, service, model.ScopeRef{}, "listBackup",
		req.Params.PageSize, req.Params.PageToken, service.Reader.Backups, backupView)
	return server.ListBackup200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getBackupDestination(ctx context.Context, req server.GetBackupDestinationRequestObject) (server.GetBackupDestinationResponseObject, error) {
	service := s.deps.BackupResources
	view, tag, err := getBackupResource(ctx, service, model.ScopeRef{}, req.TargetId, service.Reader.BackupDestinations, backupDestinationView)
	return server.GetBackupDestination200JSONResponse{Body: view, Headers: server.GetBackupDestination200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listBackupDestination(ctx context.Context, req server.ListBackupDestinationRequestObject) (server.ListBackupDestinationResponseObject, error) {
	service := s.deps.BackupResources
	items, next, err := listBackupResources(ctx, service, model.ScopeRef{}, "listBackupDestination",
		req.Params.PageSize, req.Params.PageToken, service.Reader.BackupDestinations, backupDestinationView)
	return server.ListBackupDestination200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getBackupPolicy(ctx context.Context, req server.GetBackupPolicyRequestObject) (server.GetBackupPolicyResponseObject, error) {
	service := s.deps.BackupResources
	view, tag, err := getBackupResource(ctx, service, model.ScopeRef{}, req.BackupPolicyId, service.Reader.BackupPolicies, backupPolicyView)
	return server.GetBackupPolicy200JSONResponse{Body: view, Headers: server.GetBackupPolicy200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listBackupPolicy(ctx context.Context, req server.ListBackupPolicyRequestObject) (server.ListBackupPolicyResponseObject, error) {
	service := s.deps.BackupResources
	items, next, err := listBackupResources(ctx, service, model.ScopeRef{}, "listBackupPolicy",
		req.Params.PageSize, req.Params.PageToken, service.Reader.BackupPolicies, backupPolicyView)
	return server.ListBackupPolicy200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getVolumeClaim(ctx context.Context, req server.GetVolumeClaimRequestObject) (server.GetVolumeClaimResponseObject, error) {
	service := s.deps.BackupResources
	ref := service.volumeScope(req.OrgId, req.ProjectId, req.EnvironmentId)
	view, tag, err := getBackupResource(ctx, service, ref, req.VolumeClaimId, service.Reader.VolumeClaims, volumeClaimView)
	return server.GetVolumeClaim200JSONResponse{Body: view, Headers: server.GetVolumeClaim200ResponseHeaders{ETag: tag}}, err
}

func (s *strictServer) listVolumeClaim(ctx context.Context, req server.ListVolumeClaimRequestObject) (server.ListVolumeClaimResponseObject, error) {
	service := s.deps.BackupResources
	ref := service.volumeScope(req.OrgId, req.ProjectId, req.EnvironmentId)
	items, next, err := listBackupResources(ctx, service, ref, "listVolumeClaim",
		req.Params.PageSize, req.Params.PageToken, service.Reader.VolumeClaims, volumeClaimView)
	return server.ListVolumeClaim200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *BackupResources) volumeScope(org, project, environment server.UID) model.ScopeRef {
	return model.ScopeRef{InstallationID: s.Installation, OrganizationID: work.ID(org), ProjectID: work.ID(project),
		EnvironmentID: work.ID(environment)}
}

func (s *BackupResources) scope(ctx context.Context, ref model.ScopeRef) (ports.TenantScope, error) {
	if ref == (model.ScopeRef{}) {
		return s.Reader.BackupScope(ctx, Principal(ctx))
	}
	scope, err := model.NewTenantScope(Principal(ctx), work.ScopeEnvironment, ref)
	if err != nil {
		return ports.TenantScope{}, errcode.REQ001
	}
	return scope, nil
}

type backupPageRow interface {
	CursorPosition() (work.ID, time.Time)
}

func getBackupResource[Row, View any](ctx context.Context, service *BackupResources, ref model.ScopeRef, id server.UID,
	read func(context.Context, ports.BackupResourceQuery) ([]Row, error),
	view func(model.ScopeRef, Row) (View, string, error)) (View, *string, error) {
	var empty View
	if id == (server.UID{}) {
		return empty, nil, errcode.REQ001
	}
	scope, err := service.scope(ctx, ref)
	if err != nil {
		return empty, nil, hideDenied(err)
	}
	rows, err := read(ctx, ports.BackupResourceQuery{Scope: scope, ID: work.ID(id), Limit: 1, AsOf: time.Now().UTC()})
	if err != nil {
		return empty, nil, hideDenied(err)
	}
	if len(rows) == 0 {
		return empty, nil, errcode.RES001
	}
	ports.ObserveAuditOrganization(ctx, scope.Ref().OrganizationID)
	body, tag, err := view(scope.Ref(), rows[0])
	return body, new(strconv.Quote(tag)), err
}

func listBackupResources[Row backupPageRow, View any](ctx context.Context, service *BackupResources, ref model.ScopeRef,
	action model.Action, size *int, token *string, read func(context.Context, ports.BackupResourceQuery) ([]Row, error),
	view func(model.ScopeRef, Row) (View, string, error)) ([]View, *string, error) {
	scope, err := service.scope(ctx, ref)
	if err != nil {
		return nil, nil, hideDenied(err)
	}
	limit := 50
	if size != nil {
		limit = *size
	}
	if limit < 1 || limit > 100 {
		return nil, nil, errcode.REQ001
	}
	cursor := paging.Binding{Key: service.CursorKey, Scope: scope, Domain: "codename/backup-resources/v1/", Action: action}
	query := ports.BackupResourceQuery{Scope: scope, Limit: int32(limit + 1), AsOf: time.Now().UTC().Truncate(time.Microsecond)}
	if token != nil {
		query.AsOf, query.BeforeTime, query.Before, err = cursor.Decode(query.AsOf, *token)
		if err != nil {
			return nil, nil, err
		}
	}
	rows, err := read(ctx, query)
	if err != nil {
		return nil, nil, hideDenied(err)
	}
	ports.ObserveAuditOrganization(ctx, scope.Ref().OrganizationID)
	count := min(len(rows), limit)
	items := make([]View, 0, count)
	for _, row := range rows[:count] {
		body, _, err := view(scope.Ref(), row)
		if err != nil {
			return nil, nil, err
		}
		items = append(items, body)
	}
	var next *string
	if len(rows) > limit {
		id, created := rows[count-1].CursorPosition()
		next = cursor.Encode(query.AsOf, created, id)
	}
	return items, next, nil
}

func backupMetadata(row ports.BackupResourceMeta) server.InstallationMetadata {
	return server.InstallationMetadata{
		Uid: server.UID(row.ID), Name: row.Name, Generation: row.Generation,
		CreatedAt: row.Created.UTC(), UpdatedAt: row.Updated.UTC(),
	}
}

func backupView(ref model.ScopeRef, row ports.BackupRecord) (server.Backup, string, error) {
	status := &server.BackupStatus{Phase: server.BackupStatusPhase(row.Phase), ObservedGeneration: int(row.Generation),
		Conditions: []server.Condition{}, CompletedAt: row.Completed, VerifiedAt: row.Verified}
	if row.ArtifactDigest != nil {
		status.ArtifactDigest = new("sha256:" + row.ArtifactDigest.String())
	}
	body := server.Backup{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Backup", Metadata: backupMetadata(row.BackupResourceMeta),
		Spec: server.BackupSpec{PolicyRef: server.UID(row.Policy), TargetRef: server.UID(ref.InstallationID)}, Status: status}
	tag, err := representation.Version(body)
	body.Metadata.ResourceVersion = tag
	return body, tag, err
}

func backupDestinationView(_ model.ScopeRef, row ports.BackupDestinationRecord) (server.BackupDestinationSummary, string, error) {
	body := server.BackupDestinationSummary{Uid: server.UID(row.ID), Name: row.Name, Bucket: row.Bucket, CheckedAt: row.Checked}
	if row.Prefix != "" {
		body.Prefix = new(row.Prefix)
	}
	tag, err := representation.Version(struct {
		Value      server.BackupDestinationSummary
		Generation int64
	}{body, row.Generation})
	return body, tag, err
}

func backupPolicyView(ref model.ScopeRef, row ports.BackupPolicyRecord) (server.BackupPolicy, string, error) {
	body := server.BackupPolicy{ApiVersion: server.CodenameExamplev1alpha1, Kind: "BackupPolicy", Metadata: backupMetadata(row.BackupResourceMeta),
		Spec: server.BackupPolicySpec{TargetRef: server.UID(ref.InstallationID), DestinationRef: server.UID(row.Destination),
			Schedule: server.BackupPolicySpecSchedule(row.Schedule), RetentionDays: row.RetentionDays},
		Status: &server.BackupPolicyStatus{Phase: server.CommonPhaseUnknown, Conditions: []server.Condition{}}}
	if row.Evaluation {
		body.Status.Conditions = append(body.Status.Conditions, server.Condition{
			Type: "RecoveryEvidence", Status: server.ConditionStatusFalse, Reason: "CheckpointUnconfigured",
			Message: new("DR 증거 미설정"), LastTransitionTime: row.Updated.UTC(),
		})
	}
	tag, err := representation.Version(body)
	body.Metadata.ResourceVersion = tag
	return body, tag, err
}

func volumeClaimView(ref model.ScopeRef, row ports.VolumeClaimRecord) (server.VolumeClaim, string, error) {
	body := server.VolumeClaim{ApiVersion: server.CodenameExamplev1alpha1, Kind: "VolumeClaim",
		Metadata: server.EnvironmentMetadata{Uid: server.UID(row.ID), Name: row.Name, Org: server.UID(ref.OrganizationID),
			Project: server.UID(ref.ProjectID), Environment: server.UID(ref.EnvironmentID), Generation: row.Generation,
			CreatedAt: row.Created.UTC(), UpdatedAt: row.Updated.UTC()},
		Spec: server.VolumeClaimSpec{ServerRef: server.UID(row.Server), AccessMode: server.VolumeClaimSpecAccessMode(row.AccessMode),
			Size: volumeClaimSize(row.SizeBytes)},
		Status: &server.VolumeClaimStatus{Phase: server.CommonPhaseUnknown, Conditions: []server.Condition{}}}
	tag, err := representation.Version(body)
	body.Metadata.ResourceVersion = tag
	return body, tag, err
}

func volumeClaimSize(bytes int64) string {
	for _, unit := range []struct {
		size   int64
		suffix string
	}{{1 << 40, "Ti"}, {1 << 30, "Gi"}, {1 << 20, "Mi"}} {
		if bytes%unit.size == 0 {
			return strconv.FormatInt(bytes/unit.size, 10) + unit.suffix
		}
	}
	// The API reports the smallest supported capacity that covers older byte values.
	return strconv.FormatInt((bytes-1)/(1<<20)+1, 10) + "Mi"
}

func isBackupRead(op string) bool {
	switch op {
	case "getBackup", "listBackup", "getBackupDestination", "listBackupDestination",
		"getBackupPolicy", "listBackupPolicy", "getVolumeClaim", "listVolumeClaim", "verifyBackupDestination":
		return true
	default:
		return false
	}
}
