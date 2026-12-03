package rest

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/codename-dev/codename/internal/domain/plans"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func (s *strictServer) planSpecApply(ctx context.Context, req server.PlanSpecApplyRequestObject) (server.PlanSpecApplyResponseObject, error) {
	body, err := s.specPlan(ctx, req.OrgId, req.ProjectId, req.EnvironmentId, "planSpecApply",
		req.Params.IdempotencyKey, req.Body.Documents, req.Body.BaseGenerations, nil, nil)
	return server.PlanSpecApply201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *strictServer) planImportBundle(ctx context.Context, req server.PlanImportBundleRequestObject) (server.PlanImportBundleResponseObject, error) {
	mapping, err := newBundleMapping(req.Body.ReferenceMap)
	if err != nil {
		return nil, err
	}
	body, err := s.specPlan(ctx, req.OrgId, req.ProjectId, req.EnvironmentId, "planImportBundle",
		req.Params.IdempotencyKey, req.Body.Bundle.Documents, req.Body.BaseGenerations, req.Body.Bundle.RequiredSecretKeys, mapping)
	return server.PlanImportBundle201JSONResponse{PlanCreatedJSONResponse: body}, err
}

func (s *strictServer) specPlan(ctx context.Context, org, project, environment server.UID, action model.Action, key string,
	input []server.Declaration, base map[string]int, required []string, mapping bundleMapping) (server.PlanCreatedJSONResponse, error) {
	scope, err := s.edgeScope(ctx, org, project, environment)
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	pointer := documentsPointer(string(action))
	docs, issues := reviewDeclarations(pointer, input)
	if len(issues) != 0 {
		return server.PlanCreatedJSONResponse{}, rejectedFields(issues)
	}
	git, issues := declaredGitBindings(pointer, docs)
	if len(issues) != 0 {
		return server.PlanCreatedJSONResponse{}, rejectedFields(issues)
	}
	request := plans.Specification{
		Documents: make([]plans.SpecificationDocument, 0, len(docs)), BaseGenerations: make(map[string]int64, len(base)),
		RequiredSecretKeys: slices.Clone(required),
	}
	slices.Sort(request.RequiredSecretKeys)
	request.RequiredSecretKeys = slices.Compact(request.RequiredSecretKeys)
	for name, gen := range base {
		request.BaseGenerations[name] = int64(gen)
	}
	for _, doc := range docs {
		if doc.Metadata.Labels != nil && len(*doc.Metadata.Labels) != 0 ||
			doc.Metadata.Annotations != nil && len(*doc.Metadata.Annotations) != 0 {
			return server.PlanCreatedJSONResponse{}, errcode.REQ006
		}
		spec, err := remapBundleDocument(doc, mapping)
		if err != nil {
			return server.PlanCreatedJSONResponse{}, err
		}
		request.Documents = append(request.Documents, plans.SpecificationDocument{Kind: doc.Kind, Name: doc.Metadata.Name, Spec: spec})
	}
	slices.SortFunc(request.Documents, func(a, b plans.SpecificationDocument) int { return strings.Compare(a.Key(), b.Key()) })
	create := plans.CreateRequest{Scope: scope, RequestID: ports.RequestIDFromContext(ctx), Action: action,
		Target: work.ID(environment), Input: request, IdempotencyKey: key}
	images := declaredImages(pointer, docs)
	if len(images) != 0 || len(git) != 0 {
		create.PrepareInput = func(ctx context.Context, tx ports.TenantTx) (any, error) {
			return s.bindSpecSources(ctx, tx, action, request, images, git)
		}
	}
	return s.createPlan(ctx, create)
}

// bindSpecSources records the organization's approved source and registry references in the plan.
func (s *strictServer) bindSpecSources(ctx context.Context, tx ports.TenantTx, action model.Action,
	request plans.Specification, images []declaredImage, git []declaredGitBinding) (plans.Specification, error) {
	request.Documents = slices.Clone(request.Documents)
	position := make(map[string]int, len(request.Documents))
	for i, doc := range request.Documents {
		position[doc.Key()] = i
	}
	var unmatched []string
	for _, image := range images {
		registry, found, err := s.deps.Edge.Specs.ImageRegistry(ctx, tx, action, image.Origin, image.Repository)
		if err != nil {
			return plans.Specification{}, err
		}
		if !found {
			unmatched = append(unmatched, image.path)
		}
		request.Documents[position[image.key]].Registry = registry
	}
	for _, declaration := range git {
		binding, invalid, err := s.bindGitSpec(ctx, tx, action, declaration)
		if err != nil {
			return plans.Specification{}, err
		}
		unmatched = append(unmatched, invalid...)
		request.Documents[position[declaration.key]].Git = &binding
	}
	if len(unmatched) != 0 {
		return plans.Specification{}, errcode.Invalid(unmatched...)
	}
	return request, nil
}

func (s *strictServer) createConfigurationPlan(ctx context.Context, scope ports.TenantScope, action model.Action, target work.ID, key string,
	input any) (server.PlanCreatedJSONResponse, error) {
	request := plans.CreateRequest{
		Scope: scope, RequestID: ports.RequestIDFromContext(ctx), Action: action, Target: target, Input: input, IdempotencyKey: key,
	}
	if s.deps.Edge.PrepareRouteInput != nil && (action == "planRouteSet" || action == "planRouteDelete") {
		request.PrepareInput = func(ctx context.Context, tx ports.TenantTx) (any, error) {
			return s.deps.Edge.PrepareRouteInput(ctx, tx, action, target, input)
		}
	}
	return s.createPlan(ctx, request)
}

func (s *strictServer) createPlan(ctx context.Context, request plans.CreateRequest) (server.PlanCreatedJSONResponse, error) {
	body, err := s.deps.PlanOperations.PlanRelease(ctx, request)
	if err != nil {
		return server.PlanCreatedJSONResponse{}, err
	}
	return server.PlanCreatedJSONResponse{Body: body, Headers: server.PlanCreatedResponseHeaders{
		ETag: edgeETag(body.Status.Digest), Location: new("/api/v1/change-plans/" + body.Metadata.Uid.String()),
	}}, nil
}

type bundleReference struct {
	kind server.BundleReferenceMappingKind
	from server.UID
}

type bundleMapping map[bundleReference]server.UID

func newBundleMapping(input *[]server.BundleReferenceMapping) (bundleMapping, error) {
	if input == nil {
		return nil, nil
	}
	mapping := make(bundleMapping, len(*input))
	for _, ref := range *input {
		key := bundleReference{ref.Kind, ref.ExportedRef}
		if _, exists := mapping[key]; exists || ref.ExportedRef == (server.UID{}) || ref.TargetRef == (server.UID{}) {
			return nil, errcode.REQ006
		}
		mapping[key] = ref.TargetRef
	}
	return mapping, nil
}

func (m bundleMapping) replace(kind server.BundleReferenceMappingKind, ref *server.UID) {
	if ref != nil {
		if value, found := m[bundleReference{kind, *ref}]; found {
			*ref = value
		}
	}
}

func remapBundleDocument(doc declaration, m bundleMapping) (json.RawMessage, error) {
	if len(m) == 0 {
		return doc.Spec, nil
	}
	switch doc.Kind {
	case "Application":
		var spec server.ApplicationSpec
		if json.Unmarshal(doc.Spec, &spec) != nil {
			return nil, errcode.REQ006
		}
		if err := remapApplication(&spec, m); err != nil {
			return nil, err
		}
		return json.Marshal(spec)
	case "PlacementGroup":
		var spec server.PlacementGroupSpec
		if json.Unmarshal(doc.Spec, &spec) != nil {
			return nil, errcode.REQ006
		}
		m.replace("Server", spec.EdgeServerRef)
		for i := range spec.TargetRefs {
			if spec.TargetRefs[i].Kind == "Server" {
				m.replace("Server", &spec.TargetRefs[i].Uid)
			}
		}
		return json.Marshal(spec)
	case "VolumeClaim":
		var spec server.VolumeClaimSpec
		if json.Unmarshal(doc.Spec, &spec) != nil {
			return nil, errcode.REQ006
		}
		m.replace("Server", &spec.ServerRef)
		return json.Marshal(spec)
	case "Route":
		var spec server.RouteSpec
		if json.Unmarshal(doc.Spec, &spec) != nil {
			return nil, errcode.REQ006
		}
		m.replace("Application", &spec.ApplicationRef)
		m.replace("ProviderAccount", spec.Dns.ProviderAccountRef)
		m.replace("Tunnel", spec.Exposure.TunnelRef)
		for i := range spec.Routing.GroupRefs {
			m.replace("PlacementGroup", &spec.Routing.GroupRefs[i])
		}
		return json.Marshal(spec)
	default:
		return doc.Spec, nil
	}
}

func remapApplication(spec *server.ApplicationSpec, m bundleMapping) error {
	for i := range spec.Placements {
		placement := &spec.Placements[i]
		m.replace("PlacementGroup", &placement.GroupRef)
		if placement.Scheduling != nil {
			m.replace("Server", placement.Scheduling.ServerRef)
		}
	}
	remapBuildSecrets(spec.Build, m)
	for _, service := range spec.Services {
		remapBuildSecrets(service.Build, m)
		if err := remapServiceEnvironment(service.Env, m); err != nil {
			return err
		}
		if service.Volumes != nil {
			for i := range *service.Volumes {
				m.replace("VolumeClaim", &(*service.Volumes)[i].ClaimRef)
			}
		}
	}
	return nil
}

func remapServiceEnvironment(environment *map[string]server.EnvValue, m bundleMapping) error {
	if environment == nil {
		return nil
	}
	for key, value := range *environment {
		ref, err := value.AsEnvSecretRef()
		if err != nil || ref.SecretRef == (server.UID{}) {
			continue
		}
		m.replace("SecretRef", &ref.SecretRef)
		if err := value.FromEnvSecretRef(ref); err != nil {
			return err
		}
		(*environment)[key] = value
	}
	return nil
}

func remapBuildSecrets(build *server.DockerfileBuild, m bundleMapping) {
	if build != nil && build.Secrets != nil {
		for i := range *build.Secrets {
			m.replace("SecretRef", &(*build.Secrets)[i])
		}
	}
}
