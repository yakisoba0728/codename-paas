package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"

	sqlgen "github.com/codename-dev/codename/internal/gen/sql"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/jackc/pgx/v5/pgtype"
)

type sourceSecretRef struct {
	id      work.ID
	version work.ID
	purpose ports.SecretPurpose
}

func (db *tenantTx) supplySecrets(ctx context.Context, app work.ID, git *ports.DeploymentGitSource) ([]ports.SupplySecret, error) {
	ref := db.session.scope.Ref()
	services, err := db.queries.ReadSupplyServices(ctx, sqlgen.ReadSupplyServicesParams{
		OrgID: db.org(), ProjectID: postgresID(ref.ProjectID), EnvironmentID: postgresID(ref.EnvironmentID), ApplicationID: postgresID(app),
	})
	if err != nil {
		return nil, databaseError("could not read services for supplied revision", err)
	}
	if len(services) > 50 {
		return nil, errcode.RUN002
	}
	pins := make(map[sourceSecretRef]ports.SupplySecret)
	var bindings []ports.SupplySecret
	for _, service := range services {
		references, err := readSourceSecretRefs(service.Spec, service.SecretBindings, git)
		if err != nil {
			return nil, err
		}
		for _, secret := range references {
			pin, ok := pins[secret]
			if !ok {
				pin, err = db.pinSourceSecret(ctx, ref.ProjectID, ref.EnvironmentID, secret)
				if err != nil {
					return nil, err
				}
				pins[secret] = pin
			}
			pin.Service = service.ID.Bytes
			bindings = append(bindings, pin)
		}
	}
	if !consistentImplicitSecretPins(pins) {
		return nil, errcode.PLAN003
	}
	if len(bindings) > 500 {
		return nil, errcode.RUN002
	}
	slices.SortFunc(bindings, compareSourceSecret)
	return slices.CompactFunc(bindings, func(a, b ports.SupplySecret) bool {
		return compareSourceSecret(a, b) == 0
	}), nil
}

// Latest and explicit pins are read in separate statements. If a newer
// explicit pin appeared between them, require a new consistent approval.
func consistentImplicitSecretPins(pins map[sourceSecretRef]ports.SupplySecret) bool {
	for reference, pin := range pins {
		if reference.version == (work.ID{}) {
			continue
		}
		reference.version = work.ID{}
		if latest, ok := pins[reference]; ok && pin.Generation > latest.Generation {
			return false
		}
	}
	return true
}

func readSourceSecretRefs(raw, pinned []byte, git *ports.DeploymentGitSource) ([]sourceSecretRef, error) {
	var service struct{ Env map[string]json.RawMessage }
	var versions map[string]work.ID
	if json.Unmarshal(raw, &service) != nil || json.Unmarshal(pinned, &versions) != nil {
		return nil, errcode.PLATFORM001
	}
	references := make(map[sourceSecretRef]bool)
	for name, value := range service.Env {
		if len(value) > 0 && value[0] == '"' {
			continue
		}
		var valueRef struct{ SecretRef work.ID }
		if json.Unmarshal(value, &valueRef) != nil || valueRef.SecretRef == (work.ID{}) {
			return nil, errcode.RUN002
		}
		references[sourceSecretRef{id: valueRef.SecretRef, version: versions[name], purpose: "runtime"}] = true
	}
	if git != nil {
		for _, id := range git.Build.Secrets {
			references[sourceSecretRef{id: id, purpose: "build"}] = true
		}
	}
	result := make([]sourceSecretRef, 0, len(references))
	for reference := range references {
		result = append(result, reference)
	}
	return result, nil
}

func (db *tenantTx) pinSourceSecret(ctx context.Context, project, environment work.ID, ref sourceSecretRef) (ports.SupplySecret, error) {
	version, err := db.queries.ReadSupplySecret(ctx, sqlgen.ReadSupplySecretParams{
		OrgID: db.org(), ID: postgresID(ref.id), ProjectID: postgresID(project), EnvironmentID: postgresID(environment),
		Purpose: string(ref.purpose), VersionID: postgresID(ref.version),
	})
	if err != nil {
		return ports.SupplySecret{}, sourceLookup(err)
	}
	if version.VersionNo <= 0 {
		return ports.SupplySecret{}, errcode.PLATFORM001
	}
	return ports.SupplySecret{
		Name: version.SecretKey, Generation: work.Generation(version.VersionNo),
		Binding: ports.SecretVersionRef{SecretID: ref.id, VersionID: version.ID.Bytes, Purpose: ref.purpose},
	}, nil
}

func compareSourceSecret(a, b ports.SupplySecret) int {
	if order := bytes.Compare(a.Service[:], b.Service[:]); order != 0 {
		return order
	}
	if order := bytes.Compare(a.Binding.VersionID[:], b.Binding.VersionID[:]); order != 0 {
		return order
	}
	return strings.Compare(string(a.Binding.Purpose), string(b.Binding.Purpose))
}

func (db *tenantTx) insertSupplySecrets(ctx context.Context, row sqlgen.ReadSupplyOperationRow,
	revision pgtype.UUID, bindings []ports.SupplySecret) error {
	for _, binding := range bindings {
		err := db.queries.InsertSupplyRevisionSecret(ctx, sqlgen.InsertSupplyRevisionSecretParams{
			OrgID: db.org(), ProjectID: row.ProjectID, EnvironmentID: row.EnvironmentID, ApplicationID: row.SubjectID,
			RevisionID: revision, ServiceID: postgresID(binding.Service), VersionID: postgresID(binding.Binding.VersionID),
			Purpose: string(binding.Binding.Purpose),
		})
		if err != nil {
			return databaseError("could not pin supplied revision secret version", err)
		}
	}
	return nil
}
