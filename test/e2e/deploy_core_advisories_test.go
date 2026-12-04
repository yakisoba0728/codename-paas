//go:build linux && deploy && integration

package e2e

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The cases below bind the v0.1 runtime cells whose defense the control plane and the shared agent core enforce
// (D-066 (나)). The deployed stack is the shipped roles and the shipped agent on DinD. Each case passes its control,
// sends the advisory's request shape through the product and leaves runDeployCases to require that nothing was issued,
// that no engine, deployment or workload container changed and that no credential surfaced.

// denySpec requires the product to refuse a deployed application plan that mutate changed.
func denySpec(t *testing.T, own *deployTenant, label string, mutate func(map[string]any)) apiReply {
	t.Helper()
	spec := own.appSpec()
	mutate(spec)
	reply := own.owner.plan(t, label, own.environment+"/spec/plan",
		map[string]any{"documents": []any{deployedAppDocument(spec)}, "baseGenerations": map[string]any{"Application/deploy-app": own.generation}})
	invalid(t, reply)
	return reply
}

// validDeclaration is the control of the declaration cases: the product validates the deployed declaration.
func validDeclaration(own *deployTenant) func(*testing.T) {
	return func(t *testing.T) {
		reply := own.owner.send(t, "validate the supported workload declaration", http.MethodPost,
			own.environment+"/spec/validate", documents(deployedAppDocument(own.appSpec())), nil)
		if valid, ok := validation(reply); !ok || !valid {
			t.Fatal("the deployed application declaration did not validate")
		}
	}
}

func volumes(mounts ...map[string]any) func(map[string]any) {
	return func(spec map[string]any) { webService(spec)["volumes"] = mounts }
}

// canaryValue registers a fresh synthetic credential with the stack's leak scan and returns it.
func canaryValue(own *deployTenant, kind string) string {
	value := "synthetic-" + strings.ToLower(rand.Text())
	own.stack.canary(kind, []byte(value))
	return value
}

// agentFiles reads every regular file the node's released agent keeps in its directory. It requires the agent's
// session file to name the node's agent, so a scan that reads nothing cannot pass for one that found no credential.
func agentFiles(t *testing.T, n *stackNode) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	require(t, filepath.WalkDir(n.dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil {
			files[strings.TrimPrefix(path, n.dir+string(filepath.Separator))] = data
		}
		return err
	}))
	if !bytes.Contains(files["session.json"], []byte(n.agent.String())) {
		t.Fatalf("agent directory scan read %d files without the node's session", len(files))
	}
	return files
}

// agentPaths lists the agent directory. SQLite keeps transient sidecar files next to the journal while the session
// commits heartbeats, so those are left out.
func agentPaths(t *testing.T, n *stackNode) []string {
	t.Helper()
	var paths []string
	require(t, filepath.WalkDir(n.dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !strings.HasSuffix(path, "-wal") && !strings.HasSuffix(path, "-shm") && !strings.HasSuffix(path, "-journal") {
			paths = append(paths, path)
		}
		return nil
	}))
	slices.Sort(paths)
	return paths
}

// absentFromAgent requires value in no file of the released agent's directory and in no refusal body.
func absentFromAgent(t *testing.T, n *stackNode, value string, replies ...apiReply) {
	t.Helper()
	files := agentFiles(t, n)
	for name, data := range files {
		if bytes.Contains(data, []byte(value)) {
			t.Errorf("the released agent file %s holds the synthetic credential", name)
		}
	}
	for _, reply := range replies {
		if bytes.Contains(reply.body, []byte(value)) {
			t.Errorf("%s %s echoed the synthetic credential", reply.method, redacted(reply.path))
		}
	}
	t.Logf("released agent directory: %d files scanned, synthetic credential 0", len(files))
}

// deployedInputCases are the CT-POL-01 cells whose unit fixture smuggles a field into signed work. On the product the
// same request is a declaration the closed specification refuses before anything is signed for the node.
func deployedInputCases(own *deployTenant) []deployCase {
	control := validDeclaration(own)
	claim := "00000000-0000-4000-8000-0000000000c1"
	var cases []deployCase
	plain := func(mutate func(map[string]any)) func(*deployTenant) (func(map[string]any), string) {
		return func(*deployTenant) (func(map[string]any), string) { return mutate, "" }
	}
	for _, tc := range []struct {
		id     string
		attack func(*deployTenant) (func(map[string]any), string)
	}{
		{"GHSA-qcf5-jjjp-7794", plain(volumes(map[string]any{"claimRef": claim, "mountPath": "/data", "content": "fixture file content"}))},
		{"GHSA-cj2c-9jx8-j427", plain(volumes(map[string]any{"claimRef": claim, "mountPath": "/data", "hostPath": "/srv/files"}))},
		{"GHSA-jrg5-2gj5-h827", plain(volumes(map[string]any{"claimRef": claim, "mountPath": "/data", "type": "bind", "source": "/var/lib"}))},
		{"GHSA-ccp8-v65g-m526", plain(volumes(map[string]any{"claimRef": "my-project", "mountPath": "/data"}))},
		{"GHSA-x3g8-6v8j-rm56", plain(volumes(map[string]any{"claimRef": claim, "mountPath": "/data", "ownerService": "libSQL production"}))},
		{"GHSA-98j8-6vjr-c3xw", plain(func(spec map[string]any) {
			webService(spec)["build"] = map[string]any{"strategy": "dockerfile", "publishDirectory": "../../"}
		})},
		{"GHSA-5cg9-38qj-8mc3", plain(gitSource("ssh://git@github.com/example/rc.git", "main"))},
		{"GHSA-x2p2-qq8g-2mqq", plain(gitSource("http://git.internal.test/team/web.git", "main"))},
		{"GHSA-qx24-jhwj-8w6x", func(own *deployTenant) (func(map[string]any), string) {
			secret := canaryValue(own, "source access token")
			return gitSource("https://x-access-token:"+secret+"@github.com/example/rc.git", "main"), secret
		}},
		{"GHSA-9932-qg8x-pr32", func(own *deployTenant) (func(map[string]any), string) {
			secret := canaryValue(own, "database password")
			return func(spec map[string]any) {
				webService(spec)["command"] = []string{"sh", "-c", "PGPASSWORD=" + secret + " psql"}
			}, secret
		}},
		{"GHSA-qqrq-r9h4-x6wp", func(own *deployTenant) (func(map[string]any), string) {
			secret := canaryValue(own, "deploy adapter token")
			return func(spec map[string]any) { webService(spec)["args"] = []string{"deploy", "--token=" + secret} }, secret
		}},
	} {
		cases = append(cases, deployCase{tc.id, control, func(t *testing.T) {
			mutate, secret := tc.attack(own)
			reply := denySpec(t, own, "refuse a workload declaration outside the fixed execution boundary", mutate)
			if secret != "" {
				absentFromAgent(t, own.node, secret, reply)
			}
		}})
	}
	return cases
}

// deployedRedactionCases are the CT-SEC-01 cells. The unit fixture masks a credential line in the agent spool. On the
// product the line rides on a refused workload declaration: the refusal, the role logs, the released agent's output and
// every file in its directory must not carry the credential, while the control line validates as a plain value.
func deployedRedactionCases(own *deployTenant) []deployCase {
	const control = "backup upload to s3.example.test/offsite completed"
	var cases []deployCase
	for _, tc := range []struct{ id, line string }{
		{"GHSA-56qv-89fq-3h2q", "upload to https://backup-key:%s@s3.example.test/offsite failed"},
		{"GHSA-7h26-hg47-p9hx", "gitops push rejected Authorization: Bearer %s"},
		{"GHSA-9889-w3j8-rm22", "credential lookup password=%s"},
		{"GHSA-9932-qg8x-pr32", "database url postgres://app:%s@db.example.test/app"},
		{"GHSA-ggrr-wrvr-x83v", "clone copied secret: %s"},
		{"GHSA-qqrq-r9h4-x6wp", "deploy adapter token=%s"},
		{"GHSA-qwxj-qch7-whpc", "server credential api_key=%s"},
		{"GHSA-w9cp-jqfw-4xj9", "-----BEGIN OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----"},
		{"GHSA-wg8x-cgq4-vjxj", "enrollment used cdn_ci_%s"},
		{"GHSA-wx75-vxph-2m2f", "provider response github_pat_%s"},
	} {
		cases = append(cases, deployCase{tc.id, func(t *testing.T) {
			spec := own.appSpec()
			webService(spec)["env"] = map[string]any{"RC_NOTE": control}
			reply := own.owner.send(t, "validate a plain workload value", http.MethodPost,
				own.environment+"/spec/validate", documents(deployedAppDocument(spec)), nil)
			if valid, ok := validation(reply); !ok || !valid {
				t.Fatal("the control line did not validate as a plain workload value")
			}
		}, func(t *testing.T) {
			secret := canaryValue(own, "credential line")
			line := fmt.Sprintf(tc.line, secret)
			reply := denySpec(t, own, "refuse a workload declaration carrying a credential line", func(spec map[string]any) {
				webService(spec)["labels"] = map[string]any{"rc.note": line}
			})
			absentFromAgent(t, own.node, secret, reply)
		}})
	}
	return cases
}

// deployedGenerationCases are the CT-GEN-01 cells. The agent executor and journal refuse stale or misaddressed work;
// the product refuses the requests that would sign it.
func deployedGenerationCases(own, victim *deployTenant) []deployCase {
	owner := own.owner
	restart := own.appPath() + "/restart/plan"
	current := func() map[string]any { return with(restartPlan("web"), generation(int(own.generation))) }
	restartOwn := func(t *testing.T) apiReply {
		reply := owner.plan(t, "plan a restart of the own deployed service", restart, current())
		allowed(t, reply, http.StatusCreated)
		return reply
	}
	var reviewed apiReply
	return []deployCase{
		{"GHSA-jj6h-388v-9rwm", func(t *testing.T) { restartOwn(t) }, func(t *testing.T) {
			hidden(t, owner.plan(t, "address the restart to the victim placement", restart,
				with(current(), map[string]any{"placementRef": victim.placement})))
		}},
		{"GHSA-87rx-r765-9c93", func(t *testing.T) { reviewed = restartOwn(t) }, func(t *testing.T) {
			var plan struct{ Metadata struct{ UID string } }
			decode(t, reviewed, http.StatusCreated, "reviewed restart plan", &plan)
			headers := idempotent()
			headers["If-Match"] = staleDigest()
			refused(t, owner.send(t, "apply the reviewed restart against a superseded digest", http.MethodPost,
				"/api/v1/change-plans/"+plan.Metadata.UID+"/apply", map[string]any{}, headers), http.StatusPreconditionFailed, "E-PLAN-001")
		}},
		{"GHSA-2jv8-39rp-cqqr", func(t *testing.T) { restartOwn(t) }, func(t *testing.T) {
			anonymous := caller{"anonymous", "", owner.api}
			headers := idempotent()
			headers["X-Forwarded-Client-Cert"] = "Subject=CN=" + victim.node.agent.String()
			headers["X-Codename-Agent"] = victim.node.agent.String()
			unauthenticated(t, anonymous.send(t, "restart under another agent's forwarded identity", http.MethodPost, restart, current(), headers))
		}},
		{"GHSA-9f4v-6m79-92m8", func(t *testing.T) { restartOwn(t) }, func(t *testing.T) {
			refused(t, owner.plan(t, "plan a restart from a stale generation", restart,
				with(restartPlan("web"), generation(int(own.generation)+7))), http.StatusConflict, "E-PLAN-003")
		}},
	}
}

// deployedSpoolCases is the CT-VOL-01 cell of the agent spool directory: no request makes the agent open a directory.
func deployedSpoolCases(own *deployTenant) []deployCase {
	owner := own.owner
	return []deployCase{{"GHSA-87rx-r765-9c93", func(t *testing.T) {
		allowed(t, owner.get(t, "read scoped logs of the own deployed application", own.appPath()+"/logs"), http.StatusOK)
	}, func(t *testing.T) {
		before := agentPaths(t, own.node)
		paths := catalogLacks(t, "unscoped runtime statistics", []string{"stats", "metrics", "top"})
		t.Logf("checked %d published paths for runtime statistics", paths)
		hidden(t, owner.get(t, "runtime statistics are unavailable", own.appPath()+"/stats"))
		hidden(t, owner.get(t, "statistics spool under a relative path", own.appPath()+"/stats/web"))
		reply := owner.get(t, "logs of a traversing service name", own.appPath()+"/logs?service=..%2F..%2Fstats")
		if reply.status/100 != 4 {
			t.Errorf("a traversing service name was answered with HTTP %d", reply.status)
		}
		if after := agentPaths(t, own.node); !slices.Equal(before, after) {
			t.Fatalf("the refused requests changed the released agent's directory: %d -> %d paths", len(before), len(after))
		}
		t.Logf("released agent directory: %d paths unchanged", len(before))
	}}}
}
