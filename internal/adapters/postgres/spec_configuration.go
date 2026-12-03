package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"maps"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/codename-dev/codename/internal/domain/plans"
	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

type specReference struct {
	Kind string
	UID  work.ID
}

type specPlacement struct {
	Name, Service string
	GroupRef      work.ID
	Replicas      int32
	Scheduling    struct{ ServerRef work.ID }
}

type specApplication struct {
	Build    struct{ Secrets []work.ID }
	Services map[string]struct {
		Availability string
		Build        struct{ Secrets []work.ID }
		Env          map[string]json.RawMessage
		Volumes      []specMount
	}
	Placements []specPlacement
}

type specMount struct {
	ClaimRef  work.ID
	MountPath string
	ReadOnly  bool
}

type specGroup struct {
	Runtime, Region string
	EdgeServerRef   work.ID
	TargetRefs      []specReference
}

type specVolume struct {
	ServerRef work.ID
	Size      string
}

type specChange struct {
	document plans.SpecificationDocument
	current  ports.DeclarationRecord
	change   string
}

func evaluateSpecification(ctx context.Context, tx *tenantTx, action model.Action, resource ports.ScopedResource,
	input json.RawMessage) (PlanEvaluation, error) {
	if tx.session.scope.Kind() != work.ScopeEnvironment || resource.Resource.ID != resource.Scope.EnvironmentID {
		return PlanEvaluation{}, errcode.RES001
	}
	var request plans.Specification
	if json.Unmarshal(input, &request) != nil {
		return PlanEvaluation{}, errcode.REQ006
	}
	changes, live, err := reviewSpecification(ctx, tx, request)
	if err != nil {
		return PlanEvaluation{}, err
	}
	ref := resource.Scope
	env, err := tx.queries.ReadPlanEnvironment(ctx, sqlgen.ReadPlanEnvironmentParams{
		OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), ID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return PlanEvaluation{}, errorsOrNotFoundCode(err, "could not read specification environment")
	}
	risk := model.RiskChange
	if action == "planImportBundle" {
		risk = model.RiskSensitive
	}
	review := &configurationReview{expected: work.Generation(unsignedCounter(env.Generation)), subjectKind: "Environment"}
	if len(live) != len(request.BaseGenerations) {
		review.stale = true
	}
	units := make([]plans.ChangeUnit, 0, len(changes))
	for _, change := range changes {
		key := change.document.Key()
		if expected, found := request.BaseGenerations[key]; !found || expected != live[key] {
			review.stale = true
		}
		if change.document.Kind == "SecretRef" || change.document.Kind == "Route" ||
			change.document.Kind == "PlacementGroup" || change.document.Kind == "VolumeClaim" ||
			changedApplicationEnvironment(change) {
			risk = model.RiskSensitive
		}
		if change.change != "" {
			review.differences = append(review.differences, ports.PlanDifferenceRecord{Component: key, Change: change.change})
			units = append(units, plans.ChangeUnit{Target: resource.Resource.ID, Transition: model.Action(key)})
		}
	}
	for _, key := range request.RequiredSecretKeys {
		review.differences = append(review.differences, ports.PlanDifferenceRecord{Component: "requiredSecretKeys/" + key, Change: "add"})
	}
	if review.differences == nil {
		review.differences = []ports.PlanDifferenceRecord{}
	}
	tx.configurationReview = review
	state, err := json.Marshal(live)
	if err != nil {
		return PlanEvaluation{}, err
	}
	resource.Resource.Generation = work.Generation(unsignedCounter(env.Generation))
	return PlanEvaluation{Resource: resource, Risk: risk, Changes: units, DiffDigest: sha256.Sum256(state)}, nil
}

// Environment edits and secret bindings use the elevated approval path.
func changedApplicationEnvironment(change specChange) bool {
	if change.document.Kind != "Application" || change.change == "" {
		return false
	}
	var before, after specApplication
	if change.current.Generation != 0 && json.Unmarshal(change.current.Spec, &before) != nil {
		return true
	}
	if json.Unmarshal(change.document.Spec, &after) != nil {
		return true
	}
	for name, service := range after.Services {
		if !maps.EqualFunc(before.Services[name].Env, service.Env,
			func(left, right json.RawMessage) bool { return string(left) == string(right) }) {
			return true
		}
	}
	return false
}

func reviewSpecification(ctx context.Context, tx *tenantTx, request plans.Specification) ([]specChange, map[string]int64, error) {
	if len(request.Documents) < 1 || len(request.Documents) > 50 {
		return nil, nil, errcode.REQ006
	}
	keys := make([]string, 0, len(request.Documents))
	for _, doc := range request.Documents {
		keys = append(keys, doc.Key())
	}
	if duplicateScopeEntries(keys) {
		return nil, nil, errcode.REQ006
	}
	rows, err := readEnvironmentDeclarations(ctx, tx, keys)
	if err != nil {
		return nil, nil, err
	}
	current := make(map[string]ports.DeclarationRecord, len(rows))
	for _, row := range rows {
		key := (plans.SpecificationDocument{Kind: row.Kind, Name: row.Name, Spec: row.Spec}).Key()
		current[key] = row
	}
	changes := make([]specChange, 0, len(request.Documents))
	generations := make(map[string]int64, len(request.Documents))
	for _, doc := range request.Documents {
		key := doc.Key()
		row := current[key]
		generations[key] = row.Generation
		change, err := reviewSpecDocument(ctx, tx, doc, row)
		if err != nil {
			return nil, nil, err
		}
		changes = append(changes, specChange{document: doc, current: row, change: change})
	}
	return changes, generations, nil
}

func reviewSpecDocument(ctx context.Context, tx *tenantTx, doc plans.SpecificationDocument, row ports.DeclarationRecord) (string, error) {
	if row.Generation != 0 {
		equal, err := plans.EqualSpecification(doc.Spec, row.Spec)
		if err != nil || equal {
			return "", err
		}
	}
	if err := validateSpecChange(ctx, tx, doc, row); err != nil {
		return "", err
	}
	if row.Generation == 0 {
		return "add", nil
	}
	return "replace", nil
}

func validateSpecChange(ctx context.Context, tx *tenantTx, doc plans.SpecificationDocument, row ports.DeclarationRecord) error {
	switch doc.Kind {
	case "Application":
		return validateSpecApplication(ctx, tx, doc, row)
	case "PlacementGroup":
		return validateSpecGroup(ctx, tx, doc, row)
	case "SecretRef":
		var spec struct {
			Key     string
			Version int64
		}
		if json.Unmarshal(doc.Spec, &spec) != nil || spec.Key == "" || spec.Version != 0 || row.Generation != 0 {
			return errcode.REQ006
		}
	case "VolumeClaim":
		var spec specVolume
		if json.Unmarshal(doc.Spec, &spec) != nil || specBytes(spec.Size) == 0 {
			return errcode.REQ006
		}
		if row.Generation != 0 {
			var before specVolume
			if json.Unmarshal(row.Spec, &before) != nil || before.ServerRef != spec.ServerRef || specBytes(before.Size) > specBytes(spec.Size) {
				return errcode.REQ006
			}
		}
		return validateSpecReference(ctx, tx, "Server", spec.ServerRef)
	case "Route":
		return errcode.ROUTE002
	default:
		return errcode.REQ006
	}
	return nil
}

func validateSpecGroup(ctx context.Context, tx *tenantTx, doc plans.SpecificationDocument, row ports.DeclarationRecord) error {
	var group specGroup
	if json.Unmarshal(doc.Spec, &group) != nil || len(group.TargetRefs) == 0 {
		return errcode.REQ006
	}
	if row.Generation != 0 {
		var old specGroup
		if json.Unmarshal(row.Spec, &old) != nil || old.Runtime != group.Runtime {
			return errcode.REQ006
		}
		for _, ref := range old.TargetRefs {
			if !slices.Contains(group.TargetRefs, ref) {
				return errcode.REQ006
			}
		}
	}
	for _, ref := range group.TargetRefs {
		if err := validateSpecReference(ctx, tx, ref.Kind, ref.UID); err != nil {
			return err
		}
	}
	return nil
}

func validateSpecApplication(ctx context.Context, tx *tenantTx, doc plans.SpecificationDocument, row ports.DeclarationRecord) error {
	var app specApplication
	if json.Unmarshal(doc.Spec, &app) != nil || len(app.Services) == 0 || len(app.Placements) == 0 {
		return errcode.REQ006
	}
	if err := validateExistingApplication(app, row); err != nil {
		return err
	}
	for _, placement := range app.Placements {
		if err := validateSpecReference(ctx, tx, "PlacementGroup", placement.GroupRef); err != nil {
			return err
		}
		if placement.Scheduling.ServerRef != (work.ID{}) {
			if err := validateSpecReference(ctx, tx, "Server", placement.Scheduling.ServerRef); err != nil {
				return err
			}
		}
	}
	return verifyApplicationStorage(ctx, tx, app)
}

func verifyApplicationStorage(ctx context.Context, tx *tenantTx, app specApplication) error {
	secrets := slices.Clone(app.Build.Secrets)
	for _, service := range app.Services {
		secrets = append(secrets, service.Build.Secrets...)
		for _, raw := range service.Env {
			var ref struct{ SecretRef work.ID }
			if json.Unmarshal(raw, &ref) == nil && ref.SecretRef != (work.ID{}) {
				secrets = append(secrets, ref.SecretRef)
			}
		}
		for _, mount := range service.Volumes {
			if err := validateSpecReference(ctx, tx, "VolumeClaim", mount.ClaimRef); err != nil {
				return err
			}
		}
	}
	for _, ref := range secrets {
		if err := validateSpecReference(ctx, tx, "SecretRef", ref); err != nil {
			return err
		}
	}
	return nil
}

func validateExistingApplication(app specApplication, row ports.DeclarationRecord) error {
	if row.Generation == 0 {
		return nil
	}
	var old specApplication
	if json.Unmarshal(row.Spec, &old) != nil {
		return errcode.REQ006
	}
	for name, service := range old.Services {
		next, found := app.Services[name]
		if !found {
			return errcode.REQ006
		}
		for _, mount := range service.Volumes {
			if !slices.ContainsFunc(next.Volumes, func(current specMount) bool { return current.MountPath == mount.MountPath }) {
				return errcode.REQ006
			}
		}
	}
	for _, placement := range old.Placements {
		if !slices.ContainsFunc(app.Placements, func(next specPlacement) bool {
			return next.Name == placement.Name && next.GroupRef == placement.GroupRef
		}) {
			return errcode.REQ006
		}
	}
	return nil
}

func validateSpecReference(ctx context.Context, tx *tenantTx, kind string, id work.ID) error {
	ref := tx.session.scope.Ref()
	found, err := tx.queries.SpecReferenceExists(ctx, sqlgen.SpecReferenceExistsParams{
		Kind: kind, ID: postgresID(id), OrgID: tx.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID),
	})
	if err != nil {
		return databaseError("could not verify specification reference", err)
	}
	if !found {
		return errcode.RES001
	}
	return nil
}

func specBytes(size string) int64 {
	if len(size) < 3 {
		return 0
	}
	n, err := strconv.ParseInt(size[:len(size)-2], 10, 64)
	multiple := map[string]int64{"Mi": 1 << 20, "Gi": 1 << 30, "Ti": 1 << 40}[size[len(size)-2:]]
	if err != nil || multiple == 0 || n <= 0 || n > (1<<63-1)/multiple {
		return 0
	}
	return n * multiple
}

func (s EdgeConfiguration) applySpecification(ctx context.Context, tx ports.TenantTx, plan model.ChangePlan) error {
	db, _, request, err := configurationInput[plans.Specification](ctx, s, tx, plan)
	if err != nil {
		return err
	}
	changes, live, err := reviewSpecification(ctx, db, request)
	if err != nil {
		return err
	}
	for key, generation := range live {
		if request.BaseGenerations[key] != generation {
			return errcode.PLAN003
		}
	}
	for _, change := range changes {
		if change.change != "" {
			if err := writeSpecDocument(ctx, db, change); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeSpecDocument(ctx context.Context, db *tenantTx, change specChange) error {
	ref, doc := db.session.scope.Ref(), change.document
	target := change.current.ID
	var err error
	if target == (work.ID{}) {
		target, err = (id.Random{}).New()
		if err != nil {
			return err
		}
	}
	project, environment := postgresID(ref.ProjectID), postgresID(ref.EnvironmentID)
	switch doc.Kind {
	case "Application":
		return writeSpecApplication(ctx, db, change, target)
	case "PlacementGroup":
		return writeSpecGroup(ctx, db, change, target)
	case "SecretRef":
		var spec struct{ Key string }
		if json.Unmarshal(doc.Spec, &spec) != nil {
			return errcode.PLATFORM001
		}
		return configurationWrite(db.queries.SetSpecSecretReference(ctx, sqlgen.SetSpecSecretReferenceParams{
			OrgID: db.org(), ProjectID: project, EnvironmentID: environment, ID: postgresID(target), SecretKey: spec.Key,
		}))
	case "VolumeClaim":
		var spec specVolume
		if json.Unmarshal(doc.Spec, &spec) != nil {
			return errcode.PLATFORM001
		}
		return configurationWrite(db.queries.SetSpecVolumeClaim(ctx, sqlgen.SetSpecVolumeClaimParams{
			OrgID: db.org(), ProjectID: project, EnvironmentID: environment, ID: postgresID(target), Name: doc.Name,
			ServerID: postgresID(spec.ServerRef), SizeBytes: specBytes(spec.Size), BaseGeneration: change.current.Generation,
		}))
	default:
		return errcode.PLATFORM001
	}
}

func writeSpecGroup(ctx context.Context, db *tenantTx, change specChange, target work.ID) error {
	ref, doc := db.session.scope.Ref(), change.document
	var spec specGroup
	if json.Unmarshal(doc.Spec, &spec) != nil {
		return errcode.PLATFORM001
	}
	project, environment, groupID := postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), postgresID(target)
	runtime := sqlgen.RuntimeKind(spec.Runtime)
	if err := configurationWrite(db.queries.SetSpecPlacementGroup(ctx, sqlgen.SetSpecPlacementGroupParams{
		OrgID: db.org(), ProjectID: project, EnvironmentID: environment, ID: groupID, Name: doc.Name, Runtime: runtime,
		Region: pgtype.Text{String: spec.Region, Valid: spec.Region != ""}, EdgeServerID: postgresID(spec.EdgeServerRef),
		BaseGeneration: change.current.Generation,
	})); err != nil {
		return err
	}
	if err := db.queries.GrantSpecPlacementGroup(ctx, sqlgen.GrantSpecPlacementGroupParams{
		OrgID: db.org(), ProjectID: project, EnvironmentID: environment, GroupID: groupID,
	}); err != nil {
		return databaseError("could not grant specification placement group", err)
	}
	for _, ref := range spec.TargetRefs {
		if err := configurationWrite(db.queries.SetSpecPlacementGroupTarget(ctx, sqlgen.SetSpecPlacementGroupTargetParams{
			OrgID: db.org(), GroupID: groupID, Runtime: runtime, ReferenceID: postgresID(ref.UID),
		})); err != nil {
			return err
		}
	}
	return nil
}

func writeSpecApplication(ctx context.Context, db *tenantTx, change specChange, target work.ID) error {
	ref, doc := db.session.scope.Ref(), change.document
	project, environment, application := postgresID(ref.ProjectID), postgresID(ref.EnvironmentID), postgresID(target)
	var app specApplication
	var raw struct{ Services map[string]json.RawMessage }
	if json.Unmarshal(doc.Spec, &app) != nil || json.Unmarshal(doc.Spec, &raw) != nil {
		return errcode.PLATFORM001
	}
	if err := configurationWrite(db.queries.SetSpecApplication(ctx, sqlgen.SetSpecApplicationParams{
		OrgID: db.org(), ProjectID: project, EnvironmentID: environment, ID: application, Name: doc.Name,
		Spec: doc.Spec, BaseGeneration: change.current.Generation,
	})); err != nil {
		return err
	}
	services := make(map[string]pgtype.UUID, len(app.Services))
	for name, service := range app.Services {
		value, err := (id.Random{}).New()
		if err != nil {
			return err
		}
		serviceID, err := db.queries.SetSpecService(ctx, sqlgen.SetSpecServiceParams{
			OrgID: db.org(), ProjectID: project, EnvironmentID: environment, ApplicationID: application, ID: postgresID(value),
			Name: name, Availability: service.Availability, Spec: raw.Services[name],
		})
		if err != nil {
			return databaseError("could not apply specification service", err)
		}
		services[name] = serviceID
		for _, mount := range service.Volumes {
			if err := configurationWrite(db.queries.SetSpecMount(ctx, sqlgen.SetSpecMountParams{
				OrgID: db.org(), ProjectID: project, EnvironmentID: environment, ApplicationID: application, ServiceID: serviceID,
				ClaimID: postgresID(mount.ClaimRef), MountPath: mount.MountPath, ReadOnly: mount.ReadOnly,
			})); err != nil {
				return err
			}
		}
	}
	for _, placement := range app.Placements {
		value, err := (id.Random{}).New()
		if err != nil {
			return err
		}
		if err := configurationWrite(db.queries.SetSpecPlacement(ctx, sqlgen.SetSpecPlacementParams{
			OrgID: db.org(), ProjectID: project, EnvironmentID: environment, ApplicationID: application, ID: postgresID(value),
			ServiceID: services[placement.Service], GroupID: postgresID(placement.GroupRef), Name: placement.Name,
			DesiredReplicas: placement.Replicas, ServerPin: postgresID(placement.Scheduling.ServerRef),
		})); err != nil {
			return err
		}
	}
	return nil
}
