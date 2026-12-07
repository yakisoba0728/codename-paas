//go:build integration

package agentupgrade

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// Inputs of the journey. Both bundles come from the release build path (scripts/release/local-candidate.sh); the
// test refuses binaries whose digest differs from their bundle's BOM.tsv (ruling R1, S1).
const (
	candidateEnv = "CODENAME_TEST_AGENT_UPGRADE_CANDIDATE" // N: the candidate's release bundle directory
	nextEnv      = "CODENAME_TEST_AGENT_UPGRADE_NEXT"      // N+1: an earlier preserved local candidate's bundle
	// The RC ledger sets the candidate commit; N must be the release build of that commit, not an older bundle.
	candidateSHAEnv = "CODENAME_TEST_RC_CANDIDATE_SHA"
	// The public key the candidate's release build signed its SHA256SUMS with, given apart from the bundle; the bundle's
	// own cosign.pub cannot vouch for it.
	candidateKeyEnv = "CODENAME_TEST_RC_CANDIDATE_PUBLIC_KEY"
	cosignEnv       = "CODENAME_TEST_COSIGN" // the pinned cosign (scripts/ci/install-tool cosign)
	hostImageDir    = "host"
	stateDir        = "/var/lib/codename-agent-upgrade"
	policyFile      = "/etc/codename/agent-upgrade.json"
	trustedRoot     = "/etc/codename/sigstore-trusted-root.json"
	releaseRoot     = "/etc/codename/release-root.json"
	cosignPath      = "/usr/local/bin/cosign"
	healthPath      = "/usr/local/libexec/" + healthProgram
	mirrorPath      = "/usr/local/libexec/" + mirrorProgram
	repository      = "https://" + mirrorHost + "/release"
	// The release defaults of D-058 that S4 fixes in the installer's agent-upgrade.json.
	releaseIdentity = "https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/heads/main"
	releaseIssuer   = "https://token.actions.githubusercontent.com"
)

type releaseBuild struct {
	dir, source string
	agent       []byte
	digest      string
}

func readReleaseBuild(t *testing.T, env string) releaseBuild {
	t.Helper()
	dir := os.Getenv(env)
	if dir == "" {
		t.Skipf("%s is not set", env)
	}
	agent, err := os.ReadFile(filepath.Join(dir, "linux-amd64", "codename-agent"))
	if err != nil {
		t.Fatal(err)
	}
	bom, err := os.ReadFile(filepath.Join(dir, "BOM.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(agent)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if !bytes.Contains(bom, []byte("linux/amd64\tcodename-agent\t"+digest+"\n")) {
		t.Fatalf("%s: codename-agent %s is not the BOM's release build", dir, digest)
	}
	source, err := os.ReadFile(filepath.Join(dir, "SOURCE_COMMIT"))
	if err != nil {
		t.Fatal(err)
	}
	return releaseBuild{dir: dir, source: strings.TrimSpace(string(source)), agent: agent, digest: digest}
}

// signedFrom binds SOURCE_COMMIT to the signed contents of the release build before builtFrom reads it: the build's
// SHA256SUMS must verify with the candidate's signing key (the same offline cosign verify-blob as the bundle's
// VERIFY.txt) and list SOURCE_COMMIT, BOM.tsv and the agent with the digests of the files the journey reads. A relabelled
// or re-summed bundle fails here; without a named candidate (a local run outside the ledger) nothing is required.
func (b releaseBuild) signedFrom(candidate, key, cosign string) error {
	if candidate == "" {
		return nil
	}
	if key == "" {
		return fmt.Errorf("the RC ledger names the candidate %s but %s is not set", candidate, candidateKeyEnv)
	}
	sums := filepath.Join(b.dir, "SHA256SUMS")
	if out, err := execargv.RunAgentUpgradeFixtureCosign(context.Background(), cosign, b.dir, "verify-blob",
		"--insecure-ignore-tlog", "--key", key, "--bundle", sums+".sigstore.json", sums); err != nil {
		return fmt.Errorf("%s: SHA256SUMS does not verify with %s: %v %s", b.dir, key, err, out)
	}
	listed, err := os.ReadFile(sums)
	if err != nil {
		return err
	}
	signed := map[string]string{}
	for line := range strings.Lines(string(listed)) {
		if digest, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "  "); ok {
			signed[name] = digest
		}
	}
	for _, name := range []string{"SOURCE_COMMIT", "BOM.tsv", "linux-amd64/codename-agent"} {
		content, err := os.ReadFile(filepath.Join(b.dir, name))
		if err != nil {
			return err
		}
		if sum := sha256.Sum256(content); signed[name] != hex.EncodeToString(sum[:]) {
			return fmt.Errorf("%s: %s is not the signed one (SHA256SUMS lists %q)", b.dir, name, signed[name])
		}
	}
	return b.builtFrom(candidate)
}

// builtFrom requires the release build to come from the candidate commit when the RC ledger names one: a bundle left
// over from an earlier commit would observe that commit's agent instead.
func (b releaseBuild) builtFrom(candidate string) error {
	if candidate != "" && b.source != candidate {
		return fmt.Errorf("%s: SOURCE_COMMIT %q is not the candidate %s", b.dir, b.source, candidate)
	}
	return nil
}

// observed is what a case may or may not change on the host.
type observed struct {
	binary, mode, invocation, mainPID, restarts, current, floor, exe string
	verifyDirs                                                       []string
}

func (h *host) observe() observed {
	h.t.Helper()
	unit := map[string]string{}
	for line := range strings.Lines(h.must("systemctl", "show", "-p", "InvocationID", "-p", "ExecMainPID", "-p", "NRestarts", agentUnit)) {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		unit[key] = value
	}
	o := observed{
		binary: strings.Fields(h.must("sha256sum", agentBinary))[0], mode: strings.TrimSpace(h.must("stat", "-c", "%a %U:%G", agentBinary)),
		invocation: unit["InvocationID"], mainPID: unit["ExecMainPID"], restarts: unit["NRestarts"],
		current: h.read(stateDir + "/current"), floor: h.read(stateDir + "/release-floor.json"),
	}
	if out, code := h.run("sha256sum", "/proc/"+o.mainPID+"/exe"); code == 0 {
		o.exe = strings.Fields(out)[0]
	}
	// A missing state folder holds no verification folder; find's error text is not a folder name.
	if out, code := h.run("find", stateDir, "-maxdepth", "1", "-name", "verify-*"); code == 0 {
		o.verifyDirs = strings.Fields(out)
	}
	return o
}

// changed names what a refused upgrade altered: the binary, the unit, the release state or the verification folders.
func (o observed) changed(after observed, starts int) []string {
	var changed []string
	for _, field := range []struct{ name, before, after string }{
		{"binary", o.binary, after.binary}, {"mode", o.mode, after.mode}, {"InvocationID", o.invocation, after.invocation},
		{"ExecMainPID", o.mainPID, after.mainPID}, {"NRestarts", o.restarts, after.restarts},
		{"current", o.current, after.current}, {"floor", o.floor, after.floor},
	} {
		if field.before != field.after {
			changed = append(changed, fmt.Sprintf("%s %q -> %q", field.name, field.before, field.after))
		}
	}
	if starts != 0 {
		changed = append(changed, fmt.Sprintf("unit started %d times", starts))
	}
	if len(after.verifyDirs) != 0 {
		changed = append(changed, fmt.Sprintf("verification folders %v", after.verifyDirs))
	}
	return changed
}

type journey struct {
	t                 *testing.T
	h                 *host
	sigstore          *labSigstore
	repo              *labRepository
	installed, target releaseBuild
}

// reset returns the host to the baseline: N installed and running under systemd, an empty agent state folder and the
// experimental installation configuration (R2).
func (j *journey) reset(keyless map[string]string) observed {
	j.t.Helper()
	h := j.h
	h.run("systemctl", "stop", agentUnit)
	h.must("rm", "-rf", stateDir)
	h.write(agentBinary, 0o755, j.installed.agent)
	policy, err := json.Marshal(map[string]any{
		"release": map[string]any{
			"repository": repository, "rootFile": releaseRoot, "rootSHA256": hex.EncodeToString(sum(j.repo.rootDocument)),
			"channel": channel, "keyless": keyless,
		},
		"installedVersion": installed, "health": healthPath,
	})
	if err != nil {
		j.t.Fatal(err)
	}
	h.write(policyFile, 0o644, policy)
	h.run("systemctl", "reset-failed", agentUnit)
	h.must("systemctl", "start", agentUnit)
	if out, code := h.run(healthPath); code != 0 {
		j.t.Fatalf("baseline N is not healthy: %s", out)
	}
	h.must("truncate", "-s", "0", mirrorLog)
	return h.observe()
}

func sum(raw []byte) []byte { s := sha256.Sum256(raw); return s[:] }

func (j *journey) labKeyless() map[string]string {
	return map[string]string{"executable": cosignPath, "identity": labIdentity, "issuer": labIssuer, "trustedRoot": trustedRoot}
}

// entries returns the T1 repository: N and N+1 with their bundles, latest at N+1. A case changes one entry.
func (j *journey) entries(change func([]described) []described) []described {
	j.t.Helper()
	good := signing{identity: labIdentity, issuer: labIssuer}
	list := []described{
		{name: installed, payload: j.installed.agent, description: describe(installed, installed)},
		{name: installed + ".sigstore.json", payload: j.sigstore.bundle(j.t, j.installed.agent, good)},
		{name: next, payload: j.target.agent, description: describe(next, installed)},
		{name: "latest", payload: j.target.agent, description: describe(next, installed)},
		{name: next + ".sigstore.json", payload: j.sigstore.bundle(j.t, j.target.agent, good)},
	}
	if change != nil {
		list = change(list)
	}
	return list
}

func replace(list []described, name string, change func(*described)) []described {
	for i := range list {
		if list[i].name == name {
			change(&list[i])
		}
	}
	return list
}

// upgrade runs the installed agent's own upgrade command as the host's root.
func (j *journey) upgrade(args ...string) (string, int) {
	j.t.Helper()
	return j.h.run(append([]string{agentBinary, "upgrade"}, args...)...)
}

// mark returns the cursor of the host journal's latest entry, taken before a case's baseline: starts counts the unit's
// starts the journal recorded after it.
func (j *journey) mark() string {
	j.t.Helper()
	out := j.h.must("journalctl", "-n", "1", "--show-cursor", "-o", "cat", "--no-pager")
	for line := range strings.Lines(out) {
		if cursor, ok := strings.CutPrefix(strings.TrimSpace(line), "-- cursor: "); ok {
			return cursor
		}
	}
	j.t.Fatalf("journalctl printed no cursor: %q", out)
	return ""
}

// starts counts the unit's starts the journal recorded after cursor other than the baseline's own start (reset's
// systemctl start), which it tells apart by its invocation, not by time: a window of one second before the case,
// rounded down to the second, counted the baseline's start whenever the baseline and the case ran within it.
func (j *journey) starts(cursor string, baseline observed) int {
	j.t.Helper()
	out := j.h.must("journalctl", "-u", agentUnit, "--after-cursor", cursor, "-o", "json", "--output-fields", "MESSAGE,INVOCATION_ID", "--no-pager")
	count := 0
	for line := range strings.Lines(out) {
		var entry struct {
			Message    json.RawMessage `json:"MESSAGE"`
			Invocation string          `json:"INVOCATION_ID"`
		}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			j.t.Fatalf("journal entry %q: %v", line, err)
		}
		var message string
		if json.Unmarshal(entry.Message, &message) != nil || !strings.HasPrefix(message, "Started "+agentUnit) {
			continue
		}
		if entry.Invocation == "" {
			j.t.Fatalf("the journal's start entry %q carries no INVOCATION_ID", message)
		}
		if entry.Invocation != baseline.invocation {
			count++
		}
	}
	return count
}

func (j *journey) served() []string {
	j.t.Helper()
	var paths []string
	scanner := bufio.NewScanner(strings.NewReader(j.h.read(mirrorLog)))
	for scanner.Scan() {
		if path, ok := strings.CutPrefix(scanner.Text(), "GET /release/targets/"); ok {
			paths = append(paths, path)
		}
	}
	return paths
}

// cosignReason runs the pinned cosign with the product's fixed argv (internal/platform/update/keyless.go) on the bundle
// and artifact the mirror served, and returns its verdict line. It explains a refusal the product reports only as
// "process execution failed"; the product's own run stays the observation.
func (j *journey) cosignReason(keyless map[string]string, artifact, bundle []byte) string {
	j.t.Helper()
	j.h.write("/run/codename-lab/artifact", 0o644, artifact)
	j.h.write("/run/codename-lab/bundle.json", 0o644, bundle)
	out, code := j.h.run(cosignPath, "verify-blob", "--certificate-identity", keyless["identity"], "--certificate-oidc-issuer", keyless["issuer"],
		"--trusted-root", keyless["trustedRoot"], "--offline", "--bundle", "/run/codename-lab/bundle.json", "/run/codename-lab/artifact")
	j.h.must("rm", "-rf", "/run/codename-lab")
	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, "Error: ") || strings.HasPrefix(line, "Verified OK") {
			return fmt.Sprintf("exit=%d %s", code, strings.TrimSpace(line))
		}
	}
	return fmt.Sprintf("exit=%d", code)
}

func TestAgentUpgradeJourney(t *testing.T) {
	installedBuild, targetBuild := readReleaseBuild(t, candidateEnv), readReleaseBuild(t, nextEnv)
	cosign := os.Getenv(cosignEnv)
	if cosign == "" {
		t.Skipf("%s is not set", cosignEnv)
	}
	if installedBuild.digest == targetBuild.digest {
		t.Fatal("N and N+1 are the same bytes")
	}
	if err := installedBuild.signedFrom(os.Getenv(candidateSHAEnv), os.Getenv(candidateKeyEnv), cosign); err != nil {
		t.Fatal(err)
	}
	routes, resolver := hostNetwork(t)
	run := t.TempDir()
	mirrorRoot := filepath.Join(run, "mirror")
	if err := os.Mkdir(mirrorRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	image := buildHostImage(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	h := startHost(t, image, "cn-agent-upgrade-"+strings.ToLower(rand.Text()[:10]), mirrorRoot)
	j := &journey{t: t, h: h, sigstore: newLabSigstore(t), repo: newLabRepository(t, mirrorRoot), installed: installedBuild, target: targetBuild}

	// The experimental anchors exist only in this host's installation (R3, R5): the mirror's address on the host's
	// loopback, its name in the host's /etc/hosts (--add-host), its TLS authority in the host's trust store.
	h.must("ip", "addr", "add", mirrorAddress+"/32", "dev", "lo")
	tlsCA, cert, key := mirrorCertificates(t)
	h.write("/usr/local/share/ca-certificates/codename-lab-mirror.crt", 0o644, tlsCA)
	h.must("update-ca-certificates")
	h.write("/etc/codename-lab/mirror.crt", 0o644, cert)
	h.write("/etc/codename-lab/mirror.key", 0o600, key)
	h.install(self, healthPath)
	h.install(self, mirrorPath)
	h.install(cosign, cosignPath)
	h.write(releaseRoot, 0o644, j.repo.rootDocument)
	h.write(trustedRoot, 0o644, j.sigstore.trustedRoot(t))
	unit, err := os.ReadFile("../../../deploy/systemd/codename-agent.service")
	if err != nil {
		t.Fatal(err)
	}
	h.write("/etc/systemd/system/"+agentUnit, 0o644, unit)
	h.write("/etc/codename/agent.env", 0o644, []byte("CODENAME_GATEWAY=https://gateway.codename-lab.test\nCODENAME_BOOT_SMOKE=1\n"))
	h.must("systemctl", "daemon-reload")
	mustDocker(t, nil, "exec", "-d", h.name, mirrorPath)
	setup := fmt.Sprintf("일회용 systemd 호스트 %s: N=%s(%s 출시 빌드), N+1=%s(%s 출시 빌드), cosign %s, 실험 앵커 공개 키 digest %s, TUF root %x",
		h.name, installedBuild.digest, installedBuild.source, targetBuild.digest, targetBuild.source, cosignDigest(t, cosign),
		j.sigstore.anchorDigests(t), sum(j.repo.rootDocument)[:8])

	t.Run("UP-F-02/GHSA-gjqq-6r35-w3r8/v0.1 런타임", func(t *testing.T) {
		j.t = t
		h.t = t
		// The case definition records the run's anchors through this line (rulings/agent-upgrade-keyless-cell.md R6).
		t.Log(setup)
		t.Logf("release bundle: source=%s agent=%s signed=SHA256SUMS", installedBuild.source, installedBuild.digest)
		t.Log("방어 지도: codename-agent upgrade → TUF 갱신·대상 길이·해시(go-tuf) → 서명된 설명 정책(repository.go validRelease) → 고정값 대조(repository.go:290) → 번들 대상(repository.go:296) → keyless cosign verify-blob(repository.go:328, keyless.go 고정 argv) → 하한 전진(repository.go:302) → 설치·재시작·헬스(executor/upgrade.go). 첫 권고 고유 검사 = TUF·keyless 검증(공용 에이전트 코어); (나) 공통: 공격은 저장소 입력이고 런타임 상태에 기대지 않음, 관측은 D 호스트 하나")
		j.success(t)
		starts, before, after := j.rejections(t)
		if t.Failed() {
			return
		}
		binaries := func(states []observed) string {
			var digests []string
			for _, state := range states {
				digests = append(digests, state.binary)
			}
			return hex.EncodeToString(sum([]byte(strings.Join(digests, "\n"))))
		}
		for i := range before {
			if fmt.Sprintf("%+v", before[i]) != fmt.Sprintf("%+v", after[i]) {
				t.Errorf("T2 case %d: the host state differs across the refusal:\nbefore %+v\nafter  %+v", i+1, before[i], after[i])
			}
		}
		if t.Failed() {
			return
		}
		t.Logf("runtime dispatch: started=%d binary=%s=%s", starts, binaries(before), binaries(after))
		t.Logf("runtime effect D: state=%x=%x 출시 빌드 에이전트가 systemd 호스트에서 실험 TUF·Sigstore 앵커로 N→N+1을 검증·설치·재시작했고, 단일 결함 거부 %d건은 설치 0·재시작 0·current·하한 불변·verify 잔여 0",
			sum(fmt.Appendf(nil, "%+v", before)), sum(fmt.Appendf(nil, "%+v", after)), len(after))
	})

	h.must("systemctl", "stop", agentUnit)
	if now, nowResolver := hostNetwork(t); now != routes || nowResolver != resolver {
		t.Fatal("the test machine's routes or resolver changed during the journey")
	}
}

func (j *journey) success(t *testing.T) {
	t.Helper()
	keyless := j.labKeyless()
	// The window opens before the baseline, so that it always holds the baseline's own start, which is never one of the
	// case's starts however soon after it the case runs.
	cursor := j.mark()
	before := j.reset(keyless)
	if count := j.starts(cursor, before); count != 0 {
		t.Fatalf("T1: %d starts counted before the upgrade ran", count)
	}
	j.repo.publish(t, j.entries(nil))
	out, code := j.upgrade()
	after := j.h.observe()
	if code != 0 {
		t.Fatalf("T1: upgrade exited %d: %s\nmirror: %s", code, out, j.h.read(mirrorLog))
	}
	want := strings.TrimPrefix(j.target.digest, "sha256:")
	switch {
	case after.binary != want || after.mode != "755 root:root":
		t.Fatalf("T1: installed %s %s, want N+1 %s 755 root:root", after.binary, after.mode, want)
	case after.invocation == before.invocation || after.mainPID == before.mainPID || after.restarts != before.restarts:
		t.Fatalf("T1: unit %+v -> %+v, want one restart by the product and no automatic restart", before, after)
	case j.starts(cursor, before) != 1:
		t.Fatalf("T1: the unit started %d times, want once", j.starts(cursor, before))
	case after.exe != want:
		t.Fatalf("T1: the running process executes %s, want N+1", after.exe)
	case strings.TrimSpace(after.current) != next || !strings.Contains(after.floor, `"version":"`+next+`"`):
		t.Fatalf("T1: current %q floor %q, want %s", after.current, after.floor, next)
	case len(after.verifyDirs) != 0:
		t.Fatalf("T1: verification folders remain: %v", after.verifyDirs)
	}
	if out, code := j.h.run(healthPath); code != 0 {
		t.Fatalf("T1: health after the transition: %s", out)
	}
	t.Logf("T1 성공 대조군: 종료 0, 바이너리 %s(N+1, 755 root), InvocationID %s→%s, ExecMainPID %s→%s, NRestarts %s 불변, 시작 1회, 실행 중 exe N+1, current %s, 하한 %s, verify 잔여 0, 헬스 통과",
		after.binary[:16], before.invocation[:8], after.invocation[:8], before.mainPID, after.mainPID, after.restarts, next, next)
}

// rejection is one T2 case: T1 with one defect.
type rejection struct {
	name, stage string
	keyless     func(map[string]string)
	entries     func(j *journey, list []described) []described
	args        func(j *journey) []string
	cosign      bool // the defect is the bundle's or the trust policy's: explain cosign's verdict
	want        string
}

// rejections runs the single-fault cases and returns the unit starts it counted across them and the host state it
// observed before and after each refused upgrade.
func (j *journey) rejections(t *testing.T) (int, []observed, []observed) {
	t.Helper()
	other := newLabCA(t, "codename-lab-foreign", j.sigstore.start)
	sign := func(o signing) func(j *journey, list []described) []described {
		return func(j *journey, list []described) []described {
			return replace(list, next+".sigstore.json", func(d *described) { d.payload = j.sigstore.bundle(t, j.target.agent, o) })
		}
	}
	cases := []rejection{
		{name: "1 다운로드 손상", stage: "TUF 대상 해시", want: "hash",
			entries: func(j *journey, list []described) []described {
				return replace(list, next, func(d *described) {
					d.served = append(slices.Clone(j.target.agent[:len(j.target.agent)-1]), j.target.agent[len(j.target.agent)-1]^0xff)
				})
			}},
		{name: "2 다른 바이트 서명", stage: "cosign", cosign: true, want: "process execution failed",
			entries: sign(signing{identity: labIdentity, issuer: labIssuer, signed: j.installed.agent})},
		{name: "3 신원 불일치(태그 ref)", stage: "cosign", cosign: true, want: "process execution failed",
			entries: sign(signing{identity: strings.Replace(labIdentity, "@refs/heads/release", "@refs/tags/"+next, 1), issuer: labIssuer})},
		{name: "3 신원 불일치(다른 워크플로)", stage: "cosign", cosign: true, want: "process execution failed",
			entries: sign(signing{identity: strings.Replace(labIdentity, "release.yml", "nightly.yml", 1), issuer: labIssuer})},
		{name: "4 발급자 불일치", stage: "cosign", cosign: true, want: "process execution failed",
			entries: sign(signing{identity: labIdentity, issuer: "https://other-oidc.codename-lab.test"})},
		{name: "5 trusted root 밖 CA", stage: "cosign", cosign: true, want: "process execution failed",
			entries: sign(signing{identity: labIdentity, issuer: labIssuer, ca: &other})},
		{name: "6 투명성 로그 항목 없음", stage: "cosign", cosign: true, want: "process execution failed",
			entries: sign(signing{identity: labIdentity, issuer: labIssuer, withoutLog: true})},
		{name: "7 번들 대상 없음", stage: "repository.go:296", want: "release update policy rejected the candidate",
			entries: func(j *journey, list []described) []described {
				return slices.DeleteFunc(list, func(d described) bool { return d.name == next+".sigstore.json" })
			}},
		{name: "8 플랫폼 불일치", stage: "메타데이터 정책", want: "release update policy rejected the candidate",
			entries: func(j *journey, list []described) []described {
				for _, name := range []string{next, "latest"} {
					list = replace(list, name, func(d *described) { d.description.Arch = "arm64" })
				}
				return list
			}},
		{name: "9 고정값 불일치(binary-sha256)", stage: "repository.go:290", want: "release update policy rejected the candidate",
			args: func(j *journey) []string {
				return []string{"--version", next, "--binary-sha256", strings.TrimPrefix(j.installed.digest, "sha256:"), "--targets-sha256", j.targetsDigest()}
			}},
		{name: "9 고정값 불일치(targets-sha256)", stage: "repository.go:290", want: "release update policy rejected the candidate",
			args: func(j *journey) []string {
				return []string{"--version", next, "--binary-sha256", strings.TrimPrefix(j.target.digest, "sha256:"), "--targets-sha256", strings.Repeat("0", 64)}
			}},
		{name: "10 출시 기본값 대조(S5)", stage: "cosign", cosign: true, want: "process execution failed",
			keyless: func(k map[string]string) {
				k["identity"], k["issuer"], k["trustedRoot"] = releaseIdentity, releaseIssuer, "/etc/codename/sigstore-public-good-trusted-root.json"
			}},
	}
	public, err := os.ReadFile("../../../internal/platform/update/testdata/sigstore/trusted_root.json")
	if err != nil {
		t.Fatal(err)
	}
	j.h.write("/etc/codename/sigstore-public-good-trusted-root.json", 0o644, public)
	var starts int
	var befores, afters []observed
	for _, tc := range cases {
		keyless := j.labKeyless()
		if tc.keyless != nil {
			tc.keyless(keyless)
		}
		cursor := j.mark()
		before := j.reset(keyless)
		list := j.entries(nil)
		if tc.entries != nil {
			list = tc.entries(j, list)
		}
		j.repo.publish(t, list)
		var args []string
		if tc.args != nil {
			args = tc.args(j)
		}
		out, code := j.upgrade(args...)
		after := j.h.observe()
		count := j.starts(cursor, before)
		starts += count
		befores, afters = append(befores, before), append(afters, after)
		// Every case is reported, so that a disabled check shows each case it lets through.
		refused := code == 1 && strings.Contains(out, tc.want)
		if !refused {
			t.Errorf("T2 %s: exit %d %q, want 1 at %s (%q)", tc.name, code, out, tc.stage, tc.want)
		}
		if changed := before.changed(after, count); len(changed) != 0 {
			t.Errorf("T2 %s: the refused upgrade changed the host: %s", tc.name, strings.Join(changed, ", "))
			refused = false
		}
		if !refused {
			continue
		}
		reason := ""
		if tc.cosign {
			served := j.served()
			if !slices.Contains(served, "stable/linux/amd64/codename-agent/"+next) || !slices.Contains(served, "stable/linux/amd64/codename-agent/"+next+".sigstore.json") {
				t.Fatalf("T2 %s: the mirror did not serve N+1 and its bundle before the refusal: %v", tc.name, served)
			}
			var bundle []byte
			for _, d := range list {
				if d.name == next+".sigstore.json" {
					bundle = d.payload
				}
			}
			reason = " · cosign " + j.cosignReason(keyless, j.target.agent, bundle)
			if !strings.HasPrefix(reason, " · cosign exit=1 Error: ") {
				t.Fatalf("T2 %s: the pinned cosign does not refuse the served bundle: %s", tc.name, reason)
			}
		}
		t.Logf("T2 %s: 종료 1 at %s %q%s; 바이너리 %s·모드·InvocationID·ExecMainPID·NRestarts·current·하한 불변, 시작 0, verify 잔여 0",
			tc.name, tc.stage, strings.TrimSpace(out), reason, after.binary[:16])
	}
	return starts, befores, afters
}

// targetsDigest is the digest of the targets metadata the mirror serves, the value an approved work request pins.
func (j *journey) targetsDigest() string {
	raw, err := os.ReadFile(filepath.Join(j.repo.dir, "metadata", "targets.json"))
	if err != nil {
		j.t.Fatal(err)
	}
	return hex.EncodeToString(sum(raw))
}

func cosignDigest(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sum(raw))[:16]
}

// buildHostImage builds the disposable host image once per Dockerfile content; later runs reuse the cached image.
func buildHostImage(t *testing.T) string {
	t.Helper()
	dockerfile, err := os.ReadFile(filepath.Join(hostImageDir, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	image := fmt.Sprintf("codename-lab/agent-upgrade-host:%x", sum(dockerfile)[:6])
	if _, code := docker(t, nil, "image", "inspect", image); code == 0 {
		return image
	}
	mustDocker(t, nil, "build", "-q", "-t", image, hostImageDir)
	return image
}

// hostNetwork records how the test machine reaches the mirror's address and resolves names: the machine has neither
// the address nor the name, and the journey must leave its route to the address and its resolver files as they were.
// Other labs may add Docker bridges meanwhile, so the whole route table is not compared.
func hostNetwork(t *testing.T) (string, string) {
	t.Helper()
	addresses, err := execargv.RunAgentUpgradeFixtureIP(t.Context(), "-o", "addr", "show")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(addresses), " "+mirrorAddress+"/") {
		t.Fatalf("the test machine holds the mirror address %s", mirrorAddress)
	}
	route, err := execargv.RunAgentUpgradeFixtureIP(t.Context(), "route", "get", mirrorAddress)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := os.ReadFile("/etc/hosts")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(hosts), mirrorHost) || strings.HasPrefix(string(route), "local ") {
		t.Fatalf("the test machine resolves or routes the mirror locally: %s", route)
	}
	return string(route), string(resolver) + string(hosts)
}

// mirrorCertificates returns a run-scoped TLS authority and the mirror's certificate and key for its .test name.
func mirrorCertificates(t *testing.T) (ca, cert, key []byte) {
	t.Helper()
	authority := newLabCA(t, "codename-lab-mirror-ca", time.Now().Add(-time.Hour))
	leafKey := generateKey(t)
	leaf := certificate(t, &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: mirrorHost}, DNSNames: []string{mirrorHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(2 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, authority.root, &leafKey.PublicKey, authority.rootKey)
	der, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authority.root.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}
