//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/adapters/secrets"
	"github.com/codename-dev/codename/internal/client/cli"
	restclient "github.com/codename-dev/codename/internal/client/rest"
	"github.com/codename-dev/codename/internal/cp/bootstrap"
	"github.com/codename-dev/codename/internal/domain/identity"
	"github.com/codename-dev/codename/internal/domain/plans"
	client "github.com/codename-dev/codename/internal/gen/openapi/client"
	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/requestproof"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

type supplyFixture struct {
	apiFixture
	admin                                                             *pgx.Conn
	store                                                             *postgres.Store
	backend                                                           *postgres.IdentityStore
	stopAPI                                                           func() error
	auth                                                              *identity.Service
	clock                                                             *testClock
	bearer                                                            string
	orgPath, envPath                                                  string
	installation, other, project, environment, app, builder, registry work.ID
}

func TestPostgresSupplyREST(t *testing.T) {
	ctx, admin, dsns := migratedPostgres(t)
	var private *authenticatedRegistry
	if os.Getenv("CODENAME_TEST_PRIVATE_REGISTRY") == "1" {
		private = startAuthenticatedRegistry(t)
	}
	f := startSupplyFixture(t, ctx, admin, dsns, private)
	t.Run("BuildPool", f.checkSupplyPool)
	t.Run("Registry", f.checkSupplyRegistry)
	t.Run("RegistryOrigins", f.checkRegistryOriginBoundary)
	t.Run("Source", f.checkSupplySource)
	t.Run("Artifact", f.checkSupplyArtifact)
	t.Run("ArtifactCollectionConflict", f.checkArtifactCollectionConflict)
	t.Run("CollectedManifestConflict", f.checkCollectedManifestConflict)
	t.Run("Secret", f.checkSupplySecret)
	t.Run("HumanSecretStepUp", f.checkHumanSecretStepUp)
	t.Run("AISecret", f.checkAISecret)
	t.Run("PrivateArtifact", func(t *testing.T) {
		if private == nil {
			t.Skip("CODENAME_TEST_PRIVATE_REGISTRY=1")
		}
		f.checkPrivateArtifact(t, private)
	})
}

func startSupplyFixture(t *testing.T, ctx context.Context, admin *pgx.Conn, dsns map[string]string, private *authenticatedRegistry,
	configure ...func(*supplyFixture, *bootstrap.ReleaseDependencies)) *supplyFixture {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	require(t, err)
	address := listener.Addr().String()
	require(t, listener.Close())
	f := &supplyFixture{apiFixture: apiFixture{ctx: ctx, origin: "http://" + address, password: rand.Text(),
		management: &http.Client{Timeout: 5 * time.Second}}, admin: admin, installation: newFixtureID(t)}
	_, err = admin.Exec(ctx, `INSERT INTO codename.installations(id,access_profile,isolation_profile,management_origin)
VALUES ($1,'local','standard',$2)`, f.installation.String(), f.origin)
	require(t, err)
	var data [32]byte
	rand.Read(data[:])
	defer clear(data[:])
	key := secretvalue.New(data[:])
	t.Cleanup(key.Destroy)
	f.setupToken = provisionSetup(t, ctx, dsns["recovery"], f.installation, data[:])
	store, err := postgres.Open(ctx, dsns["api"], postgres.API, 4)
	require(t, err)
	t.Cleanup(store.Close)
	f.store = store
	f.backend, err = postgres.NewIdentityStore(store, f.installation, key)
	require(t, err)
	f.clock = &testClock{now: time.Now()}
	f.auth, err = identity.New(f.backend, f.clock, id.Random{}, f.installation, key)
	require(t, err)
	human, err := model.NewSubject(model.SubjectID(f.installation), model.SubjectHuman)
	require(t, err)
	operator, err := model.NewInstallAction(f.installation, human, model.InstallBootstrap)
	require(t, err)
	deps := bootstrap.IdentityAPIDependencies(f.auth, f.backend, operator)
	seal, workerKeys := fixtureSupplySealer(t, store, key)
	var inspectPrivate cpipc.RegistryInspector
	if private != nil {
		worker, err := postgres.OpenWorker(ctx, dsns["worker"], f.installation, 2, postgres.DefaultLeaseTTL)
		require(t, err)
		t.Cleanup(worker.Close)
		inspectPrivate = bootstrap.WorkerRegistryInspector(worker, f.installation, workerKeys, private)
		private.inspect = inspectPrivate
	}
	socketDir := t.TempDir()
	require(t, os.Chmod(socketDir, 0700))
	socket := filepath.Join(socketDir, "bootstrap.sock")
	run, cancel := context.WithCancel(ctx)
	releases := bootstrap.ReleaseDependencies{
		Store: store, Identity: f.backend, Installation: f.installation, CursorKey: work.Digest{1}, PlanKey: key,
		StepUp: f.auth, Confirmation: f.auth.ConsumeConfirmationInTx, SecretStage: seal,
		InspectPrivateRegistry: inspectPrivate,
		InspectRegistry: func(_ context.Context, source postgres.ArtifactRegistry, digest work.Digest) ([]string, error) {
			if source.Origin != "https://registry.example.test" || (digest != (work.Digest{1}) && digest != (work.Digest{2}) && digest != collectedManifest) {
				return nil, fmt.Errorf("unexpected registry request")
			}
			if digest == collectedManifest {
				return nil, errcode.RES001
			}
			return []string{"linux/amd64"}, nil
		},
	}
	for _, option := range configure {
		option(f, &releases)
	}
	api, err := bootstrap.StartReleaseAPI(run, bootstrap.APIConfig{
		ManagementAddress: address, ManagementOrigin: f.origin, BootstrapSocket: socket,
		AccessProfile: "local", IsolationProfile: "standard", TLSTermination: "local",
	}, deps, releases)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	f.stopAPI = func() error {
		f.management.CloseIdleConnections()
		cancel()
		return api.Wait()
	}
	t.Cleanup(func() { require(t, f.stopAPI()) })
	f.useBootstrapSocket(t, socket, 5*time.Second)
	f.waitReady(t)
	f.bootstrap(t)
	f.clock.now = time.Unix(f.step*30, 0)
	var challenge server.MFAChallenge
	f.call(t, false, "POST", "/api/v1/auth/login", "", map[string]string{"account": apiAccount, "password": f.password}, 200, &challenge)
	var issued server.SessionIssued
	f.call(t, false, "POST", "/api/v1/auth/login/verify", "", map[string]string{
		"challengeToken": challenge.ChallengeToken, "totp": f.code(f.step),
	}, 200, &issued)
	f.bearer = issued.SessionToken
	f.seedSupply(t)
	return f
}

func (f *apiFixture) useBootstrapSocket(t *testing.T, socket string, timeout time.Duration) {
	t.Helper()
	setup := secretvalue.New([]byte(f.setupToken))
	t.Cleanup(setup.Destroy)
	local, closeLocal, err := restclient.New(restclient.Options{Server: "unix://" + socket, Credential: setup})
	require(t, err)
	t.Cleanup(closeLocal)
	transport, ok := local.ClientInterface.(*client.Client)
	if !ok {
		t.Fatal("bootstrap client did not expose the generated transport")
	}
	f.local = &http.Client{Transport: supplyBootstrapTransport{transport.Client}, Timeout: timeout}
}

type supplyBootstrapTransport struct{ client.HttpRequestDoer }

func (transport supplyBootstrapTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport.Do(request)
}

func fixtureSupplySealer(t *testing.T, store *postgres.Store, key secretvalue.Value) (
	func(context.Context, ports.TenantTx, ports.PlanRef, ports.WriteOnlyValue) error, *secrets.StorageKeyring,
) {
	t.Helper()
	master, private, err := secrets.GenerateMasterKey()
	require(t, err)
	defer private.Destroy()
	recipient, runtime, err := secrets.GenerateStorageKey(master, "runtime")
	require(t, err)
	pull, wrapped, err := secrets.GenerateStorageKey(master, "registry-pull")
	require(t, err)
	ring, err := secrets.NewPublicKeyring(map[ports.SecretPurpose]string{"runtime": recipient, "registry-pull": pull})
	require(t, err)
	runtimeID, err := secrets.StorageKeyID(recipient)
	require(t, err)
	pullID, err := secrets.StorageKeyID(pull)
	require(t, err)
	worker, err := secrets.UnlockStorageManifest(private, []secrets.WrappedStorageKey{
		{Purpose: "runtime", KeyID: runtimeID, Wrapped: runtime, State: secrets.StorageKeyActive},
		{Purpose: "registry-pull", KeyID: pullID, Wrapped: wrapped, State: secrets.StorageKeyActive},
	})
	require(t, err)
	return func(ctx context.Context, tx ports.TenantTx, plan ports.PlanRef, value ports.WriteOnlyValue) error {
		_, err := store.StageSecretValue(ctx, tx, plan, func(intent ports.SecretStageIntent) (ports.SealedSecretStage, error) {
			return secrets.SealApprovedVersionStage(ring, key, intent, value)
		})
		return err
	}, worker
}

func (f *supplyFixture) seedSupply(t *testing.T) {
	t.Helper()
	require(t, f.admin.QueryRow(f.ctx, "SELECT org_id::text FROM codename.installation_owners WHERE installation_id=$1",
		f.installation.String()).Scan((*stringID)(&f.org)))
	f.other, f.project, f.environment, f.app, f.builder, f.registry = newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t), newFixtureID(t)
	f.exec(t, `INSERT INTO codename.organizations(id,installation_id,name) VALUES ($1,$2,'other')`, f.other.String(), f.installation.String())
	f.exec(t, `INSERT INTO codename.projects(org_id,id,name) VALUES ($1,$2,'supply-project')`, f.org.String(), f.project.String())
	f.exec(t, `INSERT INTO codename.environments(org_id,project_id,id,name) VALUES ($1,$2,$3,'supply-env')`,
		f.org.String(), f.project.String(), f.environment.String())
	f.exec(t, `INSERT INTO codename.servers(org_id,id,name,roles,network_provider) VALUES ($1,$2,'builder','{builder}','byo')`,
		f.org.String(), f.builder.String())
	f.exec(t, `INSERT INTO codename.registry_accounts(org_id,id,name,origin,repository) VALUES ($1,$2,'fixture-registry','https://registry.example.test','fixture/app')`, f.org.String(), f.registry.String())
	f.exec(t, `INSERT INTO codename.applications(org_id,project_id,environment_id,id,name,spec_digest,spec,registry_id)
VALUES ($1,$2,$3,$4,'supply-app',decode(repeat('01',32),'hex'),'{}',$5)`,
		f.org.String(), f.project.String(), f.environment.String(), f.app.String(), f.registry.String())
	f.exec(t, `INSERT INTO codename.services(org_id,project_id,environment_id,application_id,id,name,availability,spec)
VALUES ($1,$2,$3,$4,$5,'web','replicated','{"type":"web","availability":"replicated"}')`,
		f.org.String(), f.project.String(), f.environment.String(), f.app.String(), newFixtureID(t).String())
	f.orgPath = "/api/v1/organizations/" + f.org.String()
	f.envPath = f.orgPath + "/projects/" + f.project.String() + "/environments/" + f.environment.String()
}

func (f *supplyFixture) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	_, err := f.admin.Exec(f.ctx, query, args...)
	require(t, err)
}

func (f *supplyFixture) plan(t *testing.T, path string, body any) server.ChangePlan {
	t.Helper()
	headers := map[string]string{"Idempotency-Key": rand.Text()}
	f.callHeaders(t, false, "POST", path, "", body, headers, 401, nil)
	f.callHeaders(t, false, "POST", path, f.bearer, map[string]any{}, headers, 422, nil)
	f.callHeaders(t, false, "POST", strings.Replace(path, f.org.String(), f.other.String(), 1), f.bearer, body, headers, 404, nil)
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", path, f.bearer, body, headers, 201, &plan)
	if plan.Status == nil || plan.Status.Digest == "" {
		t.Fatal("missing plan digest")
	}
	return plan
}

func (f *supplyFixture) apply(t *testing.T, plan server.ChangePlan, body map[string]string, actor string) server.Operation {
	t.Helper()
	if actor == "" {
		actor = f.bearer
	}
	path := "/api/v1/change-plans/" + work.ID(plan.Metadata.Uid).String() + "/apply"
	headers := map[string]string{"If-Match": plans.ETag(work.Digest{1}), "Idempotency-Key": rand.Text()}
	f.callHeaders(t, false, "POST", path, actor, body, headers, 412, nil)
	headers["If-Match"] = `"` + plan.Status.Digest + `"`
	var operation, replay server.Operation
	f.callHeaders(t, false, "POST", path, actor, body, headers, 202, &operation)
	f.callHeaders(t, false, "POST", path, actor, body, headers, 202, &replay)
	if operation.Status == nil || operation.Status.Phase != server.OperationPhaseSucceeded || operation.Metadata.Uid != replay.Metadata.Uid {
		t.Fatal("apply did not complete with a stable operation identity")
	}
	return operation
}

func (f *supplyFixture) checkReads(t *testing.T, path string, uid work.ID, out any) {
	t.Helper()
	f.call(t, false, "GET", path, "", nil, 401, nil)
	f.call(t, false, "GET", path+"?pageSize=0", f.bearer, nil, 400, nil)
	f.call(t, false, "GET", path+"/"+uid.String(), "", nil, 401, nil)
	f.call(t, false, "GET", path+"/bad-uuid", f.bearer, nil, 400, nil)
	f.call(t, false, "GET", strings.Replace(path, f.org.String(), f.other.String(), 1)+"/"+uid.String(), f.bearer, nil, 404, nil)
	f.call(t, false, "GET", path+"/"+newFixtureID(t).String(), f.bearer, nil, 404, nil)
	f.call(t, false, "GET", strings.Replace(path, f.org.String(), f.other.String(), 1), f.bearer, nil, 404, nil)
	f.call(t, false, "GET", path+"/"+uid.String(), f.bearer, nil, 200, out)
}

func (f *supplyFixture) checkSupplyPool(t *testing.T) {
	path := f.orgPath + "/build-pools"
	input := server.BuildPoolPlan{Name: "supply-pool", Spec: server.BuildPoolSpec{
		Architecture: "amd64", MaxConcurrent: 2, ServerRefs: []server.UID{server.UID(f.builder)},
	}}
	f.apply(t, f.plan(t, path+"/plan", input), map[string]string{}, "")
	var page server.BuildPoolPage
	f.call(t, false, "GET", path, f.bearer, nil, 200, &page)
	if len(page.Items) != 1 || page.Items[0].Spec.MaxConcurrent != 2 || len(page.Items[0].Spec.ServerRefs) != 1 {
		t.Fatal("build pool membership was not applied")
	}
	f.checkReads(t, path, work.ID(page.Items[0].Metadata.Uid), &server.BuildPool{})
	f.checkSupplyCLI(t)
	input.BaseGeneration = 1
	input.Spec.MaxConcurrent = 3
	missingBuilder := input
	missingBuilder.Spec.ServerRefs = []server.UID{server.UID(newFixtureID(t))}
	f.callHeaders(t, false, "POST", path+"/plan", f.bearer, missingBuilder, map[string]string{"Idempotency-Key": rand.Text()}, 404, nil)
	f.apply(t, f.plan(t, path+"/plan", input), map[string]string{}, "")
	var pool server.BuildPool
	f.call(t, false, "GET", path+"/"+page.Items[0].Metadata.Uid.String(), f.bearer, nil, 200, &pool)
	f.callHeaders(t, false, "POST", path+"/plan", f.bearer, input, map[string]string{"Idempotency-Key": rand.Text()}, 409, nil)
	if pool.Metadata.Generation != 2 || pool.Spec.MaxConcurrent != 3 {
		t.Fatal("pool update was not applied")
	}
}

func (f *supplyFixture) checkSupplyCLI(t *testing.T) {
	t.Helper()
	var stdout bytes.Buffer
	options := cli.Options{Stdout: &stdout, Stderr: io.Discard, Getenv: func(name string) string {
		return map[string]string{"CODENAME_SERVER": "https://management.example.test", "CODENAME_TOKEN": f.bearer}[name]
	},
		NewClient: func(_ context.Context, connection cli.Connection) (client.ClientInterface, error) {
			return client.NewClient(f.origin, client.WithHTTPClient(f.management), client.WithRequestEditorFn(func(_ context.Context, request *http.Request) error {
				return connection.Credential.Reveal(func(raw []byte) error {
					request.Header.Set("Authorization", "Bearer "+string(raw))
					return nil
				})
			}))
		}}
	if cli.Run(f.ctx, []string{"build-pool", "list", "--org", f.org.String(), "-o", "json"}, options) != 0 ||
		!strings.Contains(stdout.String(), "supply-pool") {
		t.Fatal("generated build-pool CLI did not read the running API")
	}
}

func (f *supplyFixture) checkRegistryOriginBoundary(t *testing.T) {
	before := f.planRows(t)
	for _, origin := range []string{
		"http://registry.example.test", "https://169.254.169.254", "https://127.0.0.1:5000", "https://[::1]", "https://10.0.0.1",
		"https://127.0.0.1", "https://0.0.0.0", "https://[::]", "https://172.16.0.1", "https://192.168.1.1",
		"https://100.64.0.1", "https://100.100.100.200", "https://169.254.1.1", "https://[fe80::1]", "https://[fd00::1]",
		"https://[::ffff:127.0.0.1]", "https://[::ffff:a9fe:a9fe]", "https://2130706433", "https://0177.0.0.1",
		"https://0x7f.0.0.1", "https://0x7f000001", "https://127.1", "https://127.0.0.1.", "https://169.254.169.254.",
		"https://localhost",
	} {
		t.Run(origin, func(t *testing.T) {
			var failure server.Problem
			f.callHeaders(t, false, "POST", f.orgPath+"/registries/plan", f.bearer, server.RegistryPlan{
				Name: "blocked-origin", Origin: origin, Repository: "fixture/app",
			}, map[string]string{"Idempotency-Key": rand.Text()}, 422, &failure)
			if failure.Code != "E-REQ-006" || failure.Errors == nil || len(*failure.Errors) != 1 ||
				(*failure.Errors)[0].Path != "/origin" || (*failure.Errors)[0].Code != "E-REQ-006" {
				t.Fatal("registry validation did not identify the origin as its only rejected field")
			}
		})
	}
	if after := f.planRows(t); after != before {
		t.Fatalf("refused registry origins changed change_plans, idempotency_keys and plan_index rows from %v to %v", before, after)
	}
	f.plan(t, f.orgPath+"/registries/plan", server.RegistryPlan{Name: "public-origin", Origin: "https://8.8.8.8", Repository: "fixture/app"})
}

// planRows counts the rows that a registry plan request adds.
func (f *supplyFixture) planRows(t *testing.T) [3]int64 {
	t.Helper()
	var rows [3]int64
	require(t, f.admin.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM codename.change_plans),
		(SELECT count(*) FROM codename.idempotency_keys), (SELECT count(*) FROM codename.plan_index)`).Scan(&rows[0], &rows[1], &rows[2]))
	return rows
}

func (f *supplyFixture) checkSupplyRegistry(t *testing.T) {
	path := f.orgPath + "/registries"
	f.apply(t, f.plan(t, path+"/plan", server.RegistryPlan{
		Name: "second-registry", Origin: "https://second.example.test", Repository: "fixture/second",
	}), map[string]string{}, "")
	var first, second server.RegistrySummaryPage
	f.call(t, false, "GET", path+"?pageSize=1", f.bearer, nil, 200, &first)
	if len(first.Items) != 1 || first.NextPageToken == nil {
		t.Fatal("registry page missing cursor")
	}
	f.call(t, false, "GET", path+"?pageSize=1&pageToken="+*first.NextPageToken, f.bearer, nil, 200, &second)
	if len(second.Items) != 1 || second.Items[0].Uid == first.Items[0].Uid {
		t.Fatal("pagination did not advance")
	}
	f.call(t, false, "GET", f.orgPath+"/sources?pageToken="+*first.NextPageToken, f.bearer, nil, 400, nil)
	f.callHeaders(t, false, "POST", path+"/plan", f.bearer, server.RegistryPlan{
		Name: "invalid-origin", Origin: "https://registry.example.test/web", Repository: "fixture/app",
	}, map[string]string{"Idempotency-Key": rand.Text()}, 422, nil)
	f.checkReads(t, path, f.registry, &server.RegistrySummary{})
	update := f.plan(t, path+"/plan", server.RegistryPlan{
		Name: "fixture-registry", Origin: "https://registry.example.test", Repository: "fixture/app", BaseGeneration: 1,
	})
	if work.ID(update.Spec.SubjectRef.Uid) != f.registry {
		t.Fatal("registry update plan did not refer to the existing registry")
	}
	f.apply(t, update, map[string]string{}, "")
}

func (f *supplyFixture) checkSupplySource(t *testing.T) {
	path := f.orgPath + "/sources"
	keyVersion := f.seedSupplyVersion(t, "GITHUB_KEY", "source-key")
	hookVersion := f.seedSupplyVersion(t, "GITHUB_HOOK", "webhook")
	input := server.GitHubSourcePlan{Name: "supply-github", AppId: "1",
		InstallationId: "2", RepositoryId: "3", ApprovedBranch: "main",
		PrivateKeyRef: server.UID(keyVersion), WebhookSecretRef: server.UID(hookVersion)}
	invalid := input
	invalid.PrivateKeyRef = server.UID(hookVersion)
	f.callHeaders(t, false, "POST", path+"/github/plan", f.bearer, invalid, map[string]string{"Idempotency-Key": rand.Text()}, 404, nil)
	f.apply(t, f.plan(t, path+"/github/plan", input), map[string]string{}, "")
	var page server.GitHubSourceSummaryPage
	f.call(t, false, "GET", path, f.bearer, nil, 200, &page)
	if len(page.Items) != 1 || !page.Items[0].ApprovedBranch.Untrusted || page.Items[0].ApprovedBranch.Text != "main" {
		t.Fatal("source branch did not preserve untrusted metadata")
	}
	f.checkReads(t, path, work.ID(page.Items[0].Uid), &server.GitHubSourceSummary{})
	source := work.ID(page.Items[0].Uid)
	assertFixtureHookIndex(t, f.ctx, f.admin, f.org, source, input.ApprovedBranch)
	f.checkWebhookSourceReads(t, source, "", keyVersion.String(), hookVersion.String())
	input.BaseGeneration, input.ApprovedBranch = 1, "next"
	f.apply(t, f.plan(t, path+"/github/plan", input), map[string]string{}, "")
	assertFixtureHookIndex(t, f.ctx, f.admin, f.org, source, input.ApprovedBranch)
	f.checkWebhookSourceReads(t, source, "", keyVersion.String(), hookVersion.String())

	// An installation that already binds a different locator keeps its URL on edit.
	prior := newFixtureID(t)
	f.exec(t, "UPDATE codename.source_hook_index SET hook_id=$3 WHERE org_id=$1 AND source_id=$2", f.org, source, prior)
	input.BaseGeneration, input.ApprovedBranch = 2, "release"
	f.apply(t, f.plan(t, path+"/github/plan", input), map[string]string{}, "")
	var hook string
	require(t, f.admin.QueryRow(f.ctx, "SELECT hook_id::text FROM codename.source_hook_index WHERE org_id=$1 AND source_id=$2", f.org, source).Scan(&hook))
	if hook != prior.String() {
		t.Fatalf("editing a source changed its existing hook from %s to %s", prior, hook)
	}
}

func assertFixtureHookIndex(t *testing.T, ctx context.Context, admin *pgx.Conn, org, source work.ID, branch string) {
	t.Helper()
	var total, matching int
	require(t, admin.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE h.hook_id=h.source_id AND s.approved_branch=$3)
FROM codename.source_hook_index h JOIN codename.source_connections s ON (s.org_id,s.id)=(h.org_id,h.source_id)
WHERE h.org_id=$1 AND h.source_id=$2`, org, source, branch).Scan(&total, &matching))
	if total != 1 || matching != 1 {
		t.Fatalf("source hook index has %d rows and %d matching its source UID", total, matching)
	}
}

func (f *supplyFixture) checkWebhookSourceReads(t *testing.T, source work.ID, want string, secrets ...string) string {
	t.Helper()
	spec, err := server.GetSpec()
	require(t, err)
	path := f.orgPath + "/sources"
	read := func(endpoint, schema string) map[string]any {
		t.Helper()
		result := f.send(f.ctx, false, http.MethodGet, endpoint, f.bearer, nil, nil)
		require(t, result.err)
		if result.status != http.StatusOK {
			t.Fatalf("source read returned HTTP %d", result.status)
		}
		assertWebhookSecretsHidden(t, string(result.body), secrets...)
		var data map[string]any
		require(t, json.Unmarshal(result.body, &data))
		require(t, spec.Components.Schemas[schema].Value.VisitJSON(data))
		return data
	}
	show := read(path+"/"+source.String(), "GitHubSourceSummary")
	list := read(path, "GitHubSourceSummaryPage")
	got := fixtureWebhookPath(t, show, want)
	for _, raw := range list["items"].([]any) {
		item := raw.(map[string]any)
		if item["uid"] == source.String() {
			fixtureWebhookPath(t, item, want)
			return got
		}
	}
	t.Fatal("listed sources did not include the tested UID")
	return ""
}

func fixtureWebhookPath(t *testing.T, data map[string]any, want string) string {
	t.Helper()
	raw, present := data["webhookPath"]
	got, _ := raw.(string)
	if got != want || present != (want != "") {
		t.Fatalf("webhookPath = %q (present=%t), want %q", got, present, want)
	}
	return got
}

func assertWebhookSecretsHidden(t *testing.T, output string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if strings.Contains(output, secret) {
			t.Fatal("source output contained a webhook or private key secret")
		}
	}
}

func (f *supplyFixture) seedSupplyVersion(t *testing.T, key, purpose string) work.ID {
	t.Helper()
	ref, version := newFixtureID(t), newFixtureID(t)
	f.exec(t, `INSERT INTO codename.secret_refs(org_id,id,secret_key,delivery_mode) VALUES ($1,$2,$3,'compat')`, f.org.String(), ref.String(), key)
	f.exec(t, `INSERT INTO codename.secret_versions(org_id,secret_id,id,version_no,purpose) VALUES ($1,$2,$3,1,$4)`,
		f.org.String(), ref.String(), version.String(), purpose)
	return version
}

func (f *supplyFixture) checkSupplyArtifact(t *testing.T) {
	path := f.envPath + "/artifacts"
	submit := f.envPath + "/applications/" + f.app.String() + "/artifacts/plan"
	digest := work.Digest{1}
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org, ProjectID: f.project, EnvironmentID: f.environment}
	ci := f.issueSupplyCredential(t, identity.TokenSpec{Kind: identity.TokenCI, Scope: scope, Application: f.app,
		Permissions: []string{"artifacts:write", "operations:read"}}, map[string]any{
		"kind": "ci", "projectRef": f.project, "environmentRef": f.environment, "applicationRef": f.app,
		"scopes": []string{"artifacts:write", "operations:read"},
	})
	input := server.ArtifactPlan{BaseGeneration: 1, Digest: "sha256:" + digest.String(), RegistryRef: server.UID(f.registry)}
	headers := map[string]string{"Idempotency-Key": rand.Text()}
	f.callHeaders(t, false, "POST", submit, "", input, headers, 401, nil)
	f.callHeaders(t, false, "POST", submit, ci, map[string]any{}, headers, 422, nil)
	f.callHeaders(t, false, "POST", strings.Replace(submit, f.app.String(), newFixtureID(t).String(), 1), ci, input, headers, 404, nil)
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", submit, ci, input, headers, 201, &plan)
	operation := f.apply(t, plan, map[string]string{}, ci)
	f.call(t, false, "GET", "/api/v1/operations/"+operation.Metadata.Uid.String(), ci, nil, 200, &server.Operation{})
	f.call(t, false, "GET", path, ci, nil, 404, nil)
	var page server.ArtifactPage
	f.call(t, false, "GET", path+"?applicationRef="+f.app.String(), f.bearer, nil, 200, &page)
	if len(page.Items) != 1 || len(page.Items[0].Spec.Platforms) != 1 || page.Items[0].Spec.Digest != "sha256:"+digest.String() {
		t.Fatal("artifact metadata did not match checked manifest")
	}
	f.checkReads(t, path, work.ID(page.Items[0].Metadata.Uid), &server.Artifact{})
}

func (f *supplyFixture) checkArtifactCollectionConflict(t *testing.T) {
	digest := work.Digest{2}
	f.exec(t, "INSERT INTO codename.registry_collection_claims(org_id, registry_id, digest) VALUES ($1,$2,$3)",
		f.org.String(), f.registry.String(), digest[:])
	f.tidyCollectionClaim(t, digest)

	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org, ProjectID: f.project, EnvironmentID: f.environment}
	ci := f.issueSupplyCredential(t, identity.TokenSpec{Kind: identity.TokenCI, Scope: scope, Application: f.app,
		Permissions: []string{"artifacts:write", "operations:read"}}, map[string]any{
		"kind": "ci", "projectRef": f.project, "environmentRef": f.environment, "applicationRef": f.app,
		"scopes": []string{"artifacts:write", "operations:read"},
	})
	submit := f.envPath + "/applications/" + f.app.String() + "/artifacts/plan"
	input := server.ArtifactPlan{BaseGeneration: 1, Digest: "sha256:" + digest.String(), RegistryRef: server.UID(f.registry)}
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", submit, ci, input, map[string]string{"Idempotency-Key": rand.Text()}, http.StatusCreated, &plan)
	path := "/api/v1/change-plans/" + work.ID(plan.Metadata.Uid).String() + "/apply"
	headers := map[string]string{"If-Match": `"` + plan.Status.Digest + `"`, "Idempotency-Key": rand.Text()}
	var problem server.Problem
	f.callHeaders(t, false, "POST", path, ci, map[string]string{}, headers, http.StatusConflict, &problem)
	if problem.Code != "E-RES-002" || !strings.Contains(problem.Detail, "수집이 끝난 뒤 다시 게시") {
		t.Fatalf("수집 충돌 응답: %+v", problem)
	}
	f.exec(t, "UPDATE codename.registry_collection_claims SET deleted_at=clock_timestamp() WHERE org_id=$1 AND registry_id=$2 AND digest=$3",
		f.org.String(), f.registry.String(), digest[:])
	// A conflict leaves the plan and idempotency key available for the republished image.
	f.callHeaders(t, false, "POST", path, ci, map[string]string{}, headers, http.StatusAccepted, &server.Operation{})
}

// collectedManifest is a digest whose manifest the registry no longer serves.
var collectedManifest = work.Digest{3}

// A collector that deleted the manifest but has not released its claim keeps
// the digest in collection, so resubmitting it is a conflict, not a missing
// manifest.
func (f *supplyFixture) checkCollectedManifestConflict(t *testing.T) {
	digest := collectedManifest
	f.exec(t, "INSERT INTO codename.registry_collection_claims(org_id, registry_id, digest) VALUES ($1,$2,$3)",
		f.org.String(), f.registry.String(), digest[:])
	f.tidyCollectionClaim(t, digest)
	submit := f.envPath + "/applications/" + f.app.String() + "/artifacts/plan"
	input := server.ArtifactPlan{BaseGeneration: 1, Digest: "sha256:" + digest.String(), RegistryRef: server.UID(f.registry)}
	var problem server.Problem
	f.callHeaders(t, false, "POST", submit, f.bearer, input, map[string]string{"Idempotency-Key": rand.Text()},
		http.StatusConflict, &problem)
	if problem.Code != "E-RES-002" {
		t.Fatalf("collected manifest resubmission: %+v", problem)
	}
	f.exec(t, "UPDATE codename.registry_collection_claims SET deleted_at=clock_timestamp() WHERE org_id=$1 AND registry_id=$2 AND digest=$3",
		f.org.String(), f.registry.String(), digest[:])
	f.callHeaders(t, false, "POST", submit, f.bearer, input, map[string]string{"Idempotency-Key": rand.Text()},
		http.StatusNotFound, &problem)
	if problem.Code != "E-RES-001" {
		t.Fatalf("released claim must report the missing manifest: %+v", problem)
	}
}

func (f *supplyFixture) tidyCollectionClaim(t *testing.T, digest work.Digest) {
	t.Helper()
	t.Cleanup(func() {
		f.exec(t, "DELETE FROM codename.registry_collection_claims WHERE org_id=$1 AND registry_id=$2 AND digest=$3",
			f.org.String(), f.registry.String(), digest[:])
	})
}

func (f *supplyFixture) checkSupplySecret(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	const canary = "write-only-integration-marker"
	path := f.orgPath + "/secret-refs"
	nonce := rand.Text()
	input := server.ScopedSecretValuePlan{Key: "SUPPLY_SECRET", Purpose: "runtime", Value: new(canary)}
	headers := map[string]string{"Idempotency-Key": nonce}
	f.callHeaders(t, false, "POST", path+"/value/plan", "", input, headers, 401, nil)
	f.callHeaders(t, false, "POST", strings.Replace(path, f.org.String(), f.other.String(), 1)+"/value/plan",
		f.bearer, input, headers, 404, nil)
	f.callHeaders(t, false, "POST", path+"/value/plan", f.bearer,
		server.ScopedSecretValuePlan{Key: "SUPPLY_SECRET", Purpose: "runtime", Value: new("")}, headers, 422, nil)
	create := f.send(f.ctx, false, "POST", path+"/value/plan", f.bearer, input, headers)
	require(t, create.err)
	if create.status != 201 {
		t.Fatalf("secret plan status = %d", create.status)
	}
	var plan server.ChangePlan
	require(t, json.Unmarshal(create.body, &plan))
	if plan.Status.Phase != server.ChangePlanStatusPhaseReady || len(plan.Status.RequiredApprovals) != 0 {
		t.Fatal("human secret plan did not reach step-up review")
	}
	f.callHeaders(t, false, "POST", path+"/value/plan", f.bearer, input, headers, 201, &server.ChangePlan{})
	conflicting := input
	conflicting.Value = new("different-write-only-marker")
	rejected := f.send(f.ctx, false, "POST", path+"/value/plan", f.bearer, conflicting, headers)
	require(t, rejected.err)
	if rejected.status != 422 {
		t.Fatalf("conflicting secret plan status = %d", rejected.status)
	}
	planPath := "/api/v1/change-plans/" + plan.Metadata.Uid.String()
	f.callHeaders(t, false, "POST", planPath+"/apply", f.bearer, map[string]string{}, applyTag(plan), 403, nil)
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org}
	f.applyHumanPlan(t, f.admin, scope, f.bearer, plan, f.supplyStepUp)
	f.callHeaders(t, false, "POST", path+"/value/plan", f.bearer, input, headers, 201, &server.ChangePlan{})
	planID := work.ID(plan.Metadata.Uid)
	var id work.ID
	require(t, f.admin.QueryRow(f.ctx, `SELECT id::text FROM codename.secret_refs WHERE org_id=$1 AND secret_key='SUPPLY_SECRET'`,
		f.org.String()).Scan((*stringID)(&id)))
	var secret server.SecretRef
	f.checkReads(t, path, id, &secret)
	if secret.Status == nil || secret.Status.Version == nil || *secret.Status.Version != 1 {
		t.Fatal("approved secret version missing")
	}
	f.apply(t, f.plan(t, path+"/"+id.String()+"/bind/plan", server.SecretBindingPlan{
		ApplicationRef: server.UID(f.app), Service: "web", Key: "SUPPLY_SECRET", Delivery: "compat", Version: 1, BaseGeneration: 1,
	}), map[string]string{}, "")
	read := f.send(f.ctx, false, "GET", path+"/"+id.String(), f.bearer, nil, nil)
	require(t, read.err)
	require(t, json.Unmarshal(read.body, &secret))
	if read.status != 200 || secret.Status == nil || secret.Status.UsedBy == nil ||
		len(*secret.Status.UsedBy) != 1 || work.ID((*secret.Status.UsedBy)[0].Uid) != f.app {
		t.Fatal("secret metadata did not reflect the approved service binding")
	}
	f.callHeaders(t, false, "POST", path+"/"+newFixtureID(t).String()+"/revoke/plan", f.bearer, server.BaseGeneration{BaseGeneration: 1},
		map[string]string{"Idempotency-Key": rand.Text()}, 404, nil)
	revoke := f.plan(t, path+"/"+id.String()+"/revoke/plan", server.BaseGeneration{BaseGeneration: 1})
	f.apply(t, revoke, map[string]string{}, "")
	var revoked bool
	require(t, f.admin.QueryRow(f.ctx, `SELECT revoked_at IS NOT NULL FROM codename.secret_versions WHERE org_id=$1 AND secret_id=$2`,
		f.org.String(), id.String()).Scan(&revoked))
	if !revoked {
		t.Fatal("revoke did not mark the stored version")
	}
	list := f.send(f.ctx, false, "GET", path, f.bearer, nil, nil)
	showPlan := f.send(f.ctx, false, "GET", planPath, f.bearer, nil, nil)
	require(t, list.err)
	require(t, showPlan.err)
	if list.status != 200 || showPlan.status != 200 {
		t.Fatal("secret metadata or approved plan could not be retrieved")
	}
	f.assertSecretAbsent(t, planID, canary, create.body, rejected.body, read.body, list.body, showPlan.body, logs.Bytes())
}

// The token issuer can decide the approval requested by the token.
func (f *supplyFixture) approveAISecret(t *testing.T, plan server.ChangePlan) work.ID {
	t.Helper()
	id, intent := f.secretApproval(t, plan)
	proof := f.supplyStepUp(t, intent)
	f.callHeaders(t, false, "POST", f.orgPath+"/approvals/"+id.String()+"/approve", f.bearer, map[string]string{},
		map[string]string{"Idempotency-Key": rand.Text(), "If-Match": `"` + plan.Status.Digest + `"`, "Codename-Step-Up": proof}, 200, &server.Approval{})
	return id
}

func (f *supplyFixture) secretApproval(t *testing.T, plan server.ChangePlan) (work.ID, ports.ActionIntent) {
	t.Helper()
	var page server.ApprovalPage
	f.call(t, false, "GET", f.orgPath+"/approvals", f.bearer, nil, 200, &page)
	for _, entry := range page.Items {
		if entry.Spec.PlanRef != plan.Metadata.Uid {
			continue
		}
		id := work.ID(entry.Metadata.Uid)
		digest, err := plans.ParseIfMatch(`"` + plan.Status.Digest + `"`)
		require(t, err)
		intent, err := plans.ApprovalIntent(model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org},
			[]plans.ApprovalItem{{ID: id, PlanID: model.PlanID(plan.Metadata.Uid), Digest: digest}}, false)
		require(t, err)
		return id, intent
	}
	t.Fatal("approval list did not include the secret plan")
	return work.ID{}, ports.ActionIntent{}
}

func (f *supplyFixture) checkHumanSecretStepUp(t *testing.T) {
	var users int
	require(t, f.admin.QueryRow(f.ctx, "SELECT count(*) FROM codename.users WHERE installation_id=$1", f.installation).Scan(&users))
	if users != 1 {
		t.Fatalf("expected only the installation owner, found %d users", users)
	}
	const value = "single-owner-cli-marker"
	var out, stderr bytes.Buffer
	options := f.cliOptions(f.bearer, strings.NewReader(value), &out, &stderr)
	read := 0
	options.ReadTOTP = func(context.Context) (string, error) {
		read++
		f.step++
		f.clock.now = time.Unix(f.step*30, 0)
		return f.code(f.step), nil
	}
	exit := cli.Run(f.ctx, []string{"secret", "set", "OWNER_SECRET", "--org-id", f.org.String(), "--purpose", "runtime",
		"--base-generation", "0", "--from-stdin", "--yes", "--no-wait", "-o", "json"}, options)
	var operation server.Operation
	if exit != 0 || json.Unmarshal(out.Bytes(), &operation) != nil || operation.Spec.PlanRef == nil || read != 1 {
		t.Fatalf("owner CLI apply exit %d, TOTP reads %d: %s %s", exit, read, out.String(), stderr.String())
	}
	var phase string
	var approvals int
	require(t, f.admin.QueryRow(f.ctx, `SELECT p.phase,(SELECT count(*) FROM codename.approvals a WHERE a.org_id=p.org_id AND a.plan_id=p.id)
FROM codename.change_plans p WHERE p.org_id=$1 AND p.id=$2`, f.org, operation.Spec.PlanRef.String()).Scan(&phase, &approvals))
	if phase != "Applied" || approvals != 0 {
		t.Fatalf("owner CLI plan phase %s, approvals %d", phase, approvals)
	}
}

func (f *supplyFixture) approvalPhase(t *testing.T, plan server.ChangePlan) string {
	t.Helper()
	var phase string
	require(t, f.admin.QueryRow(f.ctx, "SELECT phase::text FROM codename.approvals WHERE org_id=$1 AND plan_id=$2",
		f.org.String(), plan.Metadata.Uid.String()).Scan(&phase))
	return phase
}

func (f *supplyFixture) checkAISecret(t *testing.T) {
	scope := model.ScopeRef{InstallationID: f.installation, OrganizationID: f.org}
	body := map[string]any{"kind": "ai", "risk": "sensitive", "toolsets": []string{"config"},
		"scopes": []string{"secrets:write-value"}}
	f.callHeaders(t, false, "POST", f.orgPath+"/tokens", f.bearer, body,
		map[string]string{"Codename-Step-Up": strings.Repeat("A", 43), "Idempotency-Key": rand.Text()}, 404, nil)
	body["acceptSecretInput"] = true
	bearer := f.issueSupplyCredential(t, identity.TokenSpec{
		Kind: identity.TokenAI, Scope: scope, Permissions: []string{"secrets:write-value"},
		Toolsets: []string{"config"}, Risk: model.RiskSensitive,
	}, body)
	const canary = "delegated-write-only-marker"
	path := f.orgPath + "/secret-refs/value/plan"
	var plan server.ChangePlan
	f.callHeaders(t, false, "POST", path, bearer,
		server.ScopedSecretValuePlan{Key: "SUPPLY_AI", Purpose: "runtime", Value: new(canary)},
		map[string]string{"Idempotency-Key": rand.Text()}, 201, &plan)
	if plan.Status == nil || plan.Status.Phase != server.ChangePlanStatusPhaseAwaitingApproval {
		t.Fatal("delegated secret write did not require approval")
	}
	applyPath := "/api/v1/change-plans/" + plan.Metadata.Uid.String() + "/apply"
	f.callHeaders(t, false, "POST", applyPath, bearer, server.ApplyInput{}, applyTag(plan), 403, nil)
	id, _ := f.secretApproval(t, plan)
	f.callHeaders(t, false, "POST", f.orgPath+"/approvals/"+id.String()+"/approve", bearer, map[string]string{},
		map[string]string{"Idempotency-Key": rand.Text(), "If-Match": `"` + plan.Status.Digest + `"`, "Codename-Step-Up": strings.Repeat("A", 43)}, 401, nil)
	approval := f.approveAISecret(t, plan)
	f.apply(t, plan, map[string]string{"approvalRef": approval.String()}, bearer)
	if phase := f.approvalPhase(t, plan); phase != "Consumed" {
		t.Fatalf("token issuer's approval phase %s", phase)
	}
	f.assertSecretAbsent(t, work.ID(plan.Metadata.Uid), canary)
}

func (f *supplyFixture) issueSupplyCredential(t *testing.T, spec identity.TokenSpec, body map[string]any) string {
	t.Helper()
	data, err := json.Marshal(body)
	require(t, err)
	digest, err := requestproof.Digest(data)
	require(t, err)
	intent := ports.ActionIntent{Action: "createToken", Resource: ports.ScopedResource{Scope: spec.Scope}, Digest: digest}
	proof := f.supplyStepUp(t, intent)
	var issued server.TokenIssued
	f.callHeaders(t, false, "POST", f.orgPath+"/tokens", f.bearer, body,
		map[string]string{"Codename-Step-Up": proof, "Idempotency-Key": rand.Text()}, 201, &issued)
	return issued.Token
}

func (f *supplyFixture) supplyStepUp(t *testing.T, intent ports.ActionIntent) string {
	t.Helper()
	return f.stepUpAs(t, f.bearer, f.totpKey, intent)
}

// stepUpAs proves intent through the API for the session bearer, whose TOTP key is key.
func (f *supplyFixture) stepUpAs(t *testing.T, bearer string, key []byte, intent ports.ActionIntent) string {
	t.Helper()
	f.step++
	f.clock.now = time.Unix(f.step*30, 0)
	scope := intent.Resource.Scope
	body := map[string]any{"operation": intent.Action, "orgRef": scope.OrganizationID, "requestDigest": "sha256:" + intent.Digest.String()}
	if scope.ProjectID != (work.ID{}) {
		body["projectRef"] = scope.ProjectID
	}
	if scope.EnvironmentID != (work.ID{}) {
		body["environmentRef"] = scope.EnvironmentID
	}
	if intent.Resource.Resource.ID != (work.ID{}) {
		body["targetRef"] = intent.Resource.Resource.ID
	}
	var challenge server.StepUpChallenge
	f.call(t, false, "POST", "/api/v1/auth/step-up/challenge", bearer, body, 200, &challenge)
	var proof server.StepUpProofIssued
	f.call(t, false, "POST", "/api/v1/auth/step-up/verify", bearer, map[string]any{
		"challengeId": challenge.ChallengeId, "totp": totpCode(key, f.step),
	}, 200, &proof)
	return proof.Proof
}

func (f *supplyFixture) assertSecretAbsent(t *testing.T, plan work.ID, canary string, surfaces ...[]byte) {
	t.Helper()
	var persisted []byte
	var consumed bool
	var ciphertext []byte
	require(t, f.admin.QueryRow(f.ctx, `SELECT
  (SELECT ciphertext IS NULL AND consumed_at IS NOT NULL FROM codename.staged_secret_values WHERE org_id=$1 AND plan_id=$2),
  (SELECT ciphertext FROM codename.secret_payloads WHERE org_id=$1 AND version_id=$2),
  convert_to((SELECT typed_input::text || sanitized_diff::text FROM codename.change_plans WHERE org_id=$1 AND id=$2) ||
    (SELECT coalesce(jsonb_agg(to_jsonb(a)), '[]')::text FROM codename.audit_events a WHERE a.org_id=$1) ||
    (SELECT coalesce(jsonb_agg(to_jsonb(a)), '[]')::text FROM codename.installation_audit a WHERE a.installation_id=$3), 'UTF8')`,
		f.org.String(), plan.String(), f.installation.String()).Scan(&consumed, &ciphertext, &persisted))
	if !consumed || len(ciphertext) < 32 {
		t.Fatal("secret stage did not become ciphertext-only immutable version")
	}
	sum := sha256.Sum256([]byte(canary))
	for _, surface := range append(surfaces, persisted, ciphertext) {
		if bytes.Contains(surface, []byte(canary)) || bytes.Contains(surface, fmt.Appendf(nil, "%x", sum)) {
			t.Fatal("secret or its public digest appeared on an observable surface")
		}
	}
}
