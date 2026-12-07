package rest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/policy"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type hierarchyCredentialKey struct{}

func hierarchyCredential(ctx context.Context) identity.AuthenticatedToken {
	credential, _ := ctx.Value(hierarchyCredentialKey{}).(identity.AuthenticatedToken)
	return credential
}

func isHierarchyOperation(action string, permission string) bool {
	switch action {
	case "getOrg", "listOrg", "getProject", "listProject", "getEnv", "listEnv", "getApp", "listApp",
		"listAudit", "listTokens", "listOperations", "listEvents", "getAppLogs", "streamOperation",
		"planProjectCreate", "planEnvironmentCreate", "planEnvironmentAIPolicy", "planAppDelete", "planAppScale",
		"planOperationCancel", "enableAI", "disableAI":
		rule, ok := policy.Lookup(model.Action(action))
		return ok && rule.Permission == permission
	default:
		return false
	}
}

func (s *strictServer) hierarchyRef(org, project, env server.UID) model.ScopeRef {
	return resourceScopeRef(s.deps.HierarchyInstallation, org, project, env)
}

func resourceScopeRef(installation work.ID, org, project, env server.UID) model.ScopeRef {
	return model.ScopeRef{InstallationID: installation, OrganizationID: work.ID(org),
		ProjectID: work.ID(project), EnvironmentID: work.ID(env)}
}

func (s *strictServer) authorizeRead(ctx context.Context, action model.Action, scope model.ScopeRef, app work.ID) error {
	credential := hierarchyCredential(ctx)
	if credential.Principal.Kind() == model.SubjectHuman {
		return s.deps.Identity.backend.AuthorizeOrganization(ctx, scope.OrganizationID, credential.Principal.ID())
	}
	grant := policy.Access{Subject: credential.Principal, Scope: credential.Scope, Target: credential.Application,
		Permissions: credential.Permissions, Tools: credential.Toolsets, MaxRisk: model.RiskRead, Generation: 1}
	switch credential.Kind {
	case identity.TokenAI:
		grant.Credential = policy.AI
	case identity.TokenPAT:
		grant.Credential = policy.PAT
	case identity.TokenCI:
		grant.Credential = policy.CI
	case identity.TokenConfirmation, identity.TokenEnrollment, "":
		return errcode.RES001
	}
	// Streaming has no MCP tool of its own. Apply the underlying operation read grant.
	if action == "streamOperation" {
		action = "getOperation"
	}
	_, err := policy.Evaluate(grant, credential.Principal, action, ports.ScopedResource{Scope: scope,
		Resource: work.ResourceRef{ID: app}}, ports.PolicySnapshot{Risk: model.RiskRead, Generation: 1}, false)
	if err != nil {
		return errcode.RES001
	}
	return nil
}

type pagePosition struct {
	ID           work.ID
	Organization work.ID
	Kind         string
	At           time.Time
}

type pageRequest struct {
	limit   int32
	after   pagePosition
	binding []byte
}

func (s *strictServer) page(ctx context.Context, action string, filter any, size *int, token *string) (pageRequest, error) {
	credential := hierarchyCredential(ctx)
	binding, err := json.Marshal([]any{action, s.deps.HierarchyInstallation, credential.Principal.Kind(),
		credential.Principal.ID(), credential.Scope, credential.Application, filter})
	if err != nil {
		return pageRequest{}, err
	}
	page := pageRequest{limit: 50, binding: binding}
	if size != nil {
		if *size < 1 || *size > 100 {
			return pageRequest{}, errcode.REQ001
		}
		page.limit = int32(*size)
	}
	if token == nil {
		return page, nil
	}
	var envelope struct {
		Position pagePosition
		Expires  time.Time
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(*token)
	if err != nil || len(data) <= sha256.Size {
		return pageRequest{}, errcode.REQ002
	}
	payload, mac := data[:len(data)-sha256.Size], data[len(data)-sha256.Size:]
	if !hmac.Equal(mac, s.pageMAC(binding, payload)) || json.Unmarshal(payload, &envelope) != nil ||
		envelope.Position.ID == (work.ID{}) || !time.Now().Before(envelope.Expires) {
		return pageRequest{}, errcode.REQ002
	}
	page.after = envelope.Position
	return page, nil
}

func (s *strictServer) pageMAC(binding, payload []byte) []byte {
	mac := hmac.New(sha256.New, s.deps.HierarchyCursorKey[:])
	mac.Write([]byte("codename/hierarchy-pagination/v1"))
	mac.Write(binding)
	mac.Write(payload)
	return mac.Sum(nil)
}

func (s *strictServer) nextPage(page pageRequest, position pagePosition) *string {
	data, _ := json.Marshal(struct {
		Position pagePosition
		Expires  time.Time
	}{position, time.Now().UTC().Add(15 * time.Minute)})
	return new(base64.RawURLEncoding.EncodeToString(append(data, s.pageMAC(page.binding, data)...)))
}

func (s *strictServer) memberOrganizations(ctx context.Context) ([]work.ID, error) {
	credential := hierarchyCredential(ctx)
	if credential.Principal.Kind() == model.SubjectAutomation {
		return []work.ID{credential.Scope.OrganizationID}, nil
	}
	return s.deps.Hierarchy.MemberOrganizations(ctx, credential.Principal)
}

func (s *strictServer) readHierarchy(ctx context.Context, action model.Action, input ports.HierarchyQuery,
	size *int, token *string) ([]ports.HierarchyRecord, *string, error) {
	page, err := s.page(ctx, string(action), input, size, token)
	if err != nil {
		return nil, nil, err
	}
	input.Limit, input.After = page.limit+1, page.after.ID
	var records []ports.HierarchyRecord
	if input.Scope.OrganizationID != (work.ID{}) {
		ref := input.Scope
		switch input.Kind {
		case "Project":
			ref.ProjectID = input.ID
		case "Environment":
			ref.EnvironmentID = input.ID
		}
		if err := s.authorizeRead(ctx, action, ref, applicationResource(input)); err != nil {
			return nil, nil, err
		}
		records, err = s.deps.Hierarchy.ReadHierarchy(ctx, input)
	} else {
		records, err = s.readOrganizations(ctx, input)
	}
	if err != nil || len(records) <= int(page.limit) {
		return records, nil, err
	}
	return records[:page.limit], s.nextPage(page, pagePosition{ID: records[page.limit-1].ID}), nil
}

func applicationResource(input ports.HierarchyQuery) work.ID {
	if input.Kind == "Application" {
		return input.ID
	}
	return work.ID{}
}

func (s *strictServer) readOrganizations(ctx context.Context, input ports.HierarchyQuery) ([]ports.HierarchyRecord, error) {
	credential := hierarchyCredential(ctx)
	if credential.Principal.Kind() == model.SubjectAutomation {
		if credential.Scope.ProjectID != (work.ID{}) || credential.Application != (work.ID{}) {
			return nil, errcode.RES001
		}
	}
	orgs, err := s.memberOrganizations(ctx)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(orgs, func(a, b work.ID) int { return bytes.Compare(a[:], b[:]) })
	var records []ports.HierarchyRecord
	for _, org := range orgs {
		if bytes.Compare(org[:], input.After[:]) <= 0 {
			continue
		}
		input.Scope.OrganizationID = org
		if err := s.authorizeRead(ctx, "listOrg", input.Scope, work.ID{}); err != nil {
			return nil, err
		}
		rows, err := s.deps.Hierarchy.ReadHierarchy(ctx, input)
		if err != nil {
			return nil, err
		}
		records = append(records, rows...)
		if len(records) == int(input.Limit) {
			break
		}
	}
	return records, nil
}

func metadata(row ports.HierarchyRecord) server.InstallationMetadata {
	return server.InstallationMetadata{Uid: server.UID(row.ID), Name: row.Name, Generation: row.Generation,
		ResourceVersion: "rv-" + strconv.FormatInt(row.Version, 10), CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt}
}

func organizationView(_ model.ScopeRef, row ports.HierarchyRecord) (server.Organization, error) {
	return server.Organization{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Organization",
		Metadata: metadata(row), Spec: server.OrganizationSpec{},
		Status: &server.OrganizationStatus{Phase: "Ready", ObservedGeneration: int(row.Generation), Conditions: []server.Condition{}}}, nil
}

func projectView(ref model.ScopeRef, row ports.HierarchyRecord) (server.Project, error) {
	md := metadata(row)
	return server.Project{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Project",
		Metadata: server.OrganizationMetadata{Uid: md.Uid, Org: server.UID(ref.OrganizationID), Name: md.Name,
			Generation: md.Generation, ResourceVersion: md.ResourceVersion, CreatedAt: md.CreatedAt, UpdatedAt: md.UpdatedAt},
		Spec: server.ProjectSpec{}, Status: &server.ProjectStatus{Phase: "Ready", ObservedGeneration: int(row.Generation), Conditions: []server.Condition{}}}, nil
}

func environmentView(ref model.ScopeRef, row ports.HierarchyRecord) (server.Environment, error) {
	md := metadata(row)
	risks := make([]server.AIPolicyConfirmationTokenRisks, 0, len(row.ConfirmationRisks))
	for _, risk := range row.ConfirmationRisks {
		risks = append(risks, server.AIPolicyConfirmationTokenRisks(risk))
	}
	return server.Environment{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Environment",
		Metadata: server.ProjectMetadata{Uid: md.Uid, Org: server.UID(ref.OrganizationID), Project: server.UID(ref.ProjectID),
			Name: md.Name, Generation: md.Generation, ResourceVersion: md.ResourceVersion, CreatedAt: md.CreatedAt, UpdatedAt: md.UpdatedAt},
		Spec: server.EnvironmentSpec{AiPolicy: server.AIPolicy{Protected: row.Protected, ConfirmationTokenRisks: risks,
			MutableKeys: new(append([]string{}, row.MutableKeys...))}},
		Status: &server.EnvironmentStatus{Phase: "Ready", ObservedGeneration: int(row.Generation), Conditions: []server.Condition{},
			AiSensitiveKeyPatterns: &server.AISensitiveKeyPatterns{Version: 1, Patterns: []string{
				"*_HOST", "*_URL", "*_URI", "*_ENDPOINT", "*_DSN", "*PROXY*", "*TLS*", "*SSL*", "*_CA_*", "*ISSUER*", "*WEBHOOK*",
				"NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "LD_*",
			}}}}, nil
}

func applicationView(ref model.ScopeRef, row ports.HierarchyRecord) (server.Application, error) {
	md := metadata(row)
	body := server.Application{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Application",
		Metadata: server.EnvironmentMetadata{Uid: md.Uid, Org: server.UID(ref.OrganizationID), Project: server.UID(ref.ProjectID),
			Environment: server.UID(ref.EnvironmentID), Name: md.Name, Generation: md.Generation, ResourceVersion: md.ResourceVersion,
			CreatedAt: md.CreatedAt, UpdatedAt: md.UpdatedAt},
		Status: &server.ApplicationStatus{Phase: "Unknown", Conditions: retainedConditions(row)}}
	err := json.Unmarshal(row.Spec, &body.Spec)
	return body, err
}

// retainedConditionMessage bounds the RetainedInstances message to the
// Condition schema's 1024 characters.
const retainedConditionMessage = 1024

// retainedConditions reports the failed candidates the application's targets
// still keep as one RetainedInstances condition (02 A.7, wave3 residual ruling
// R-4). Clients branch on the reason; the message lists revision, ordinal and
// the operation that started each, shortened to 「외 N개」 when long.
func retainedConditions(row ports.HierarchyRecord) []server.Condition {
	conditions := []server.Condition{}
	if len(row.Retained) == 0 {
		return conditions
	}
	at := row.RetainedAt
	if at.IsZero() {
		at = row.UpdatedAt
	}
	message := ""
	for i, kept := range row.Retained {
		ordinal := "unknown"
		if kept.HasOrdinal {
			ordinal = strconv.FormatUint(kept.Ordinal, 10)
		}
		item := fmt.Sprintf("revision %s ordinal %s operation %s", kept.Revision, ordinal, kept.Operation)
		if i > 0 {
			item = "; " + item
		}
		rest := fmt.Sprintf(" 외 %d개", len(row.Retained)-i)
		if utf8.RuneCountInString(message+item)+utf8.RuneCountInString(rest) > retainedConditionMessage && i+1 < len(row.Retained) ||
			utf8.RuneCountInString(message+item) > retainedConditionMessage {
			message += rest
			break
		}
		message += item
	}
	return append(conditions, server.Condition{Type: "RetainedInstances", Status: "True", Reason: "FailedCandidateRetained",
		Message: &message, LastTransitionTime: at.UTC()})
}

func hierarchyItems[T any](scope model.ScopeRef, rows []ports.HierarchyRecord, view func(model.ScopeRef, ports.HierarchyRecord) (T, error)) ([]T, error) {
	items := make([]T, 0, len(rows))
	for _, row := range rows {
		value, err := view(scope, row)
		if err != nil {
			return nil, err
		}
		items = append(items, value)
	}
	return items, nil
}

func hierarchyItem[T any](ctx context.Context, s *strictServer, action model.Action, ref model.ScopeRef, id work.ID, kind string,
	view func(model.ScopeRef, ports.HierarchyRecord) (T, error)) (item T, err error) {
	rows, _, err := s.readHierarchy(ctx, action, ports.HierarchyQuery{Scope: ref, ID: id, Kind: kind}, nil, nil)
	if err != nil {
		return item, err
	}
	if len(rows) != 1 {
		return item, errcode.RES001
	}
	return view(ref, rows[0])
}

func (s *strictServer) getOrg(ctx context.Context, req server.GetOrgRequestObject) (server.GetOrgResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, server.UID{}, server.UID{})
	item, err := hierarchyItem(ctx, s, "getOrg", ref, work.ID(req.OrgId), "Organization", organizationView)
	return server.GetOrg200JSONResponse{Body: item, Headers: server.GetOrg200ResponseHeaders{ETag: new(strconv.Quote(item.Metadata.ResourceVersion))}}, err
}

func (s *strictServer) listOrg(ctx context.Context, req server.ListOrgRequestObject) (server.ListOrgResponseObject, error) {
	ref := s.hierarchyRef(server.UID{}, server.UID{}, server.UID{})
	rows, next, err := s.readHierarchy(ctx, "listOrg", ports.HierarchyQuery{Scope: ref, Kind: "Organization", ID: work.ID{}}, req.Params.PageSize, req.Params.PageToken)
	if err != nil {
		return nil, err
	}
	items, err := hierarchyItems(ref, rows, organizationView)
	return server.ListOrg200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getProject(ctx context.Context, req server.GetProjectRequestObject) (server.GetProjectResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, server.UID{}, server.UID{})
	item, err := hierarchyItem(ctx, s, "getProject", ref, work.ID(req.ProjectId), "Project", projectView)
	return server.GetProject200JSONResponse{Body: item, Headers: server.GetProject200ResponseHeaders{ETag: new(strconv.Quote(item.Metadata.ResourceVersion))}}, err
}

func (s *strictServer) listProject(ctx context.Context, req server.ListProjectRequestObject) (server.ListProjectResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, server.UID{}, server.UID{})
	rows, next, err := s.readHierarchy(ctx, "listProject", ports.HierarchyQuery{Scope: ref, Kind: "Project", ID: work.ID{}}, req.Params.PageSize, req.Params.PageToken)
	if err != nil {
		return nil, err
	}
	items, err := hierarchyItems(ref, rows, projectView)
	return server.ListProject200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getEnv(ctx context.Context, req server.GetEnvRequestObject) (server.GetEnvResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, req.ProjectId, server.UID{})
	item, err := hierarchyItem(ctx, s, "getEnv", ref, work.ID(req.EnvironmentId), "Environment", environmentView)
	return server.GetEnv200JSONResponse{Body: item, Headers: server.GetEnv200ResponseHeaders{ETag: new(strconv.Quote(item.Metadata.ResourceVersion))}}, err
}

func (s *strictServer) listEnv(ctx context.Context, req server.ListEnvRequestObject) (server.ListEnvResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, req.ProjectId, server.UID{})
	rows, next, err := s.readHierarchy(ctx, "listEnv", ports.HierarchyQuery{Scope: ref, Kind: "Environment", ID: work.ID{}}, req.Params.PageSize, req.Params.PageToken)
	if err != nil {
		return nil, err
	}
	items, err := hierarchyItems(ref, rows, environmentView)
	return server.ListEnv200JSONResponse{Items: items, NextPageToken: next}, err
}

func (s *strictServer) getApp(ctx context.Context, req server.GetAppRequestObject) (server.GetAppResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, req.ProjectId, req.EnvironmentId)
	item, err := hierarchyItem(ctx, s, "getApp", ref, work.ID(req.AppId), "Application", applicationView)
	return server.GetApp200JSONResponse{Body: item, Headers: server.GetApp200ResponseHeaders{ETag: new(strconv.Quote(item.Metadata.ResourceVersion))}}, err
}

func (s *strictServer) listApp(ctx context.Context, req server.ListAppRequestObject) (server.ListAppResponseObject, error) {
	ref := s.hierarchyRef(req.OrgId, req.ProjectId, req.EnvironmentId)
	rows, next, err := s.readHierarchy(ctx, "listApp", ports.HierarchyQuery{Scope: ref, Kind: "Application", ID: work.ID{}}, req.Params.PageSize, req.Params.PageToken)
	if err != nil {
		return nil, err
	}
	items, err := hierarchyItems(ref, rows, applicationView)
	return server.ListApp200JSONResponse{Items: items, NextPageToken: next}, err
}
