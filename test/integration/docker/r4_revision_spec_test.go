//go:build integration

package docker_test

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestR4DockerStepResolvesNamedRoutePortFromRevision(t *testing.T) {
	if os.Getenv("CODENAME_TEST_R4_WORKER") != "1" || os.Getenv("CODENAME_TEST_POSTGRES") != "1" {
		t.Skip("CODENAME_TEST_R4_WORKER=1 CODENAME_TEST_POSTGRES=1")
	}
	image := work.Digest{0x51}
	f := r2Setup(t, t.Context(), t.TempDir(), image)
	f.seedR4ProductRelease()
	f.sql(`UPDATE revisions SET immutable_spec = jsonb_set(immutable_spec, '{services}', '{
    "another-service":{"type":"web","availability":"replicated","ports":[{"name":"web","port":80,"protocol":"http"}]},
    "service":{"type":"web","availability":"replicated","ports":[{"name":"http","port":8080,"protocol":"http"},{"name":"web","port":8443,"protocol":"http"}]}
}'::jsonb) WHERE id=$1`, r4FirstRevision)
	f.sql(`UPDATE services SET spec = jsonb_set(spec, '{ports}', '[{"name":"web","port":9000,"protocol":"http"}]'::jsonb)
WHERE name='service' AND application_id=$1`, r2App)
	f.sql(`WITH reserved AS (
    INSERT INTO host_reservations(host, installation_id, org_id, route_id, reservation_kind, reservation_generation)
    VALUES ('r4.example.test', $2, $3, '00000000-0000-4000-8000-0000000000f8', 'route', 1)
)
INSERT INTO routes(org_id, project_id, environment_id, application_id, service_id, id, host, port_name,
    exposure_mode, dns_mode, routing_mode, selected_group_id)
SELECT org_id, project_id, environment_id, application_id, service_id, '00000000-0000-4000-8000-0000000000f8',
    'r4.example.test', 'web', 'edge', 'manual', 'single', group_id FROM placements WHERE application_id=$1`, r2App, r2Installation, r2Org)
	store := must(postgres.OpenWorker(t.Context(), f.dsns["worker"], r2ID(r2Installation), 1, time.Minute))
	defer store.Close()
	key := ports.StepKey{OrganizationID: r2ID(r2Org), OperationID: ports.OperationID(r2ID(r2Operation)), TrustGeneration: 1}
	step, err := store.DockerStepSource(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if step.Port != 8443 || step.Service != r2ID("00000000-0000-4000-8000-0000000000e2") ||
		step.Repository != fixtureRepo || step.ImageDigest != image || step.Routes != 1 {
		t.Fatalf("incorrect revision backend: %+v", step)
	}
	f.sql(`UPDATE routes SET port_name='missing' WHERE host='r4.example.test'`)
	if _, err := store.DockerStepSource(t.Context(), key); !errors.Is(err, errcode.WORK001) {
		t.Fatalf("a removed named port must be rejected: %v", err)
	}
	f.sql(`UPDATE routes SET port_name='web' WHERE host='r4.example.test'`)
	f.sql(`UPDATE revisions SET immutable_spec=jsonb_set(immutable_spec, '{source,image}', '"other.example.test/system/image"')
WHERE id=$1`, r4FirstRevision)
	if _, err := store.DockerStepSource(t.Context(), key); !errors.Is(err, errcode.WORK001) {
		t.Fatalf("an image from a different repository must be rejected: %v", err)
	}
}
