package workcodec

import (
	"bytes"
	"errors"
	"regexp"
	"testing"

	agentv1 "github.com/codename-dev/codename/internal/gen/agent/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const workUID = "00000000-0000-4000-8000-000000000001"

func ensureWork() *agentv1.WorkInput {
	return &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureRevision{EnsureRevision: &agentv1.EnsureRevision{
		ApplicationId: workUID, ServiceId: workUID, RevisionId: workUID, PlacementId: workUID, Slot: 1,
		Image:    &agentv1.ImageReference{Repository: "registry.example.test/team/web", Digest: bytes.Repeat([]byte{1}, 32)},
		Settings: &agentv1.WorkloadSettings{CpuLimitMillis: 500, Namespace: "web"},
		Volumes:  []*agentv1.VolumeMount{{ClaimId: workUID, MountPath: "/data"}},
		Ports:    []*agentv1.ServicePort{{Name: "http", Port: 8080, Protocol: "http"}},
	}}}
}

func retireWork() *agentv1.WorkInput {
	return &agentv1.WorkInput{Action: &agentv1.WorkInput_RetireRevision{RetireRevision: &agentv1.RetireRevision{
		ApplicationId: workUID, ServiceId: workUID, RevisionId: workUID, PlacementId: workUID, Slot: 1,
	}}}
}

func volumeWork() *agentv1.WorkInput {
	return &agentv1.WorkInput{Action: &agentv1.WorkInput_EnsureVolume{EnsureVolume: &agentv1.EnsureVolume{
		ClaimId: workUID, SizeBytes: 1 << 30, OwnerServiceId: workUID, Uid: 1000, Gid: 1000,
	}}}
}

func buildWork() *agentv1.WorkInput {
	return &agentv1.WorkInput{Action: &agentv1.WorkInput_RunBuild{RunBuild: &agentv1.RunBuild{
		BuildPoolId: workUID, ArtifactId: workUID, SourceRef: "refs/heads/main",
		SourceCommit: "0123456789abcdef0123456789abcdef01234567", ContextDigest: bytes.Repeat([]byte{2}, 32),
		ContextRelativePath: ".", DockerfileRelativePath: "Dockerfile",
		Destination:        &agentv1.ImageReference{Repository: "registry.example.test/team/web", Digest: bytes.Repeat([]byte{3}, 32)},
		SourceConnectionId: workUID, RepositoryId: "3",
	}}}
}

// smuggle appends a field that the agent protocol does not define.
func smuggle(message proto.Message, number protowire.Number, value string) {
	reflect := message.ProtoReflect()
	reflect.SetUnknown(append(reflect.GetUnknown(), protowire.AppendString(protowire.AppendTag(nil, number, protowire.BytesType), value)...))
}

// operation replaces the typed action with an operation number outside the closed action set.
func operation(number protowire.Number, value string) func(*agentv1.WorkInput) {
	return func(input *agentv1.WorkInput) {
		input.Action = nil
		smuggle(input, number, value)
	}
}

func revisionField(number protowire.Number, value string) func(*agentv1.WorkInput) {
	return func(input *agentv1.WorkInput) { smuggle(input.GetEnsureRevision(), number, value) }
}

func settingsField(number protowire.Number, value string) func(*agentv1.WorkInput) {
	return func(input *agentv1.WorkInput) { smuggle(input.GetEnsureRevision().GetSettings(), number, value) }
}

func buildField(number protowire.Number, value string) func(*agentv1.WorkInput) {
	return func(input *agentv1.WorkInput) { smuggle(input.GetRunBuild(), number, value) }
}

func mountField(number protowire.Number, value string) func(*agentv1.WorkInput) {
	return func(input *agentv1.WorkInput) { smuggle(input.GetEnsureRevision().Volumes[0], number, value) }
}

type advisoryWork struct {
	id     string
	work   func() *agentv1.WorkInput
	change func(*agentv1.WorkInput)
}

var advisoryWorkInputs = []advisoryWork{
	{"GHSA-vx6x-6559-x35r", ensureWork, operation(11, "terminal session")},
	{"GHSA-mw6q-2hmg-mhxv", ensureWork, operation(12, "terminal ticket")},
	{"GHSA-r89g-h7x9-phr2", ensureWork, operation(13, "run host schedule")},
	{"GHSA-2xjq-p4xx-5x2p", ensureWork, operation(14, "restore database pg-main.dump")},
	{"GHSA-f7mp-9jfp-mjrr", ensureWork, operation(15, "restore database with logs")},
	{"GHSA-qh9m-682j-9fqr", ensureWork, operation(16, "managed database backup")},
	{"GHSA-q33h-22xm-4cgh", ensureWork, operation(17, "import database file")},
	{"GHSA-2w53-7ppr-3xpp", ensureWork, operation(18, "remote backup")},
	{"GHSA-9f4v-6m79-92m8", ensureWork, operation(19, "relay remote command")},
	{"GHSA-9wqm-fg79-4748", ensureWork, operation(20, "ssh command")},
	{"GHSA-56g6-wjr4-5q7p", ensureWork, operation(21, "browse repository")},
	{"GHSA-h542-rh5v-qgj2", ensureWork, operation(22, "apply patch")},
	{"GHSA-phrr-h3mm-9vp6", ensureWork, operation(23, "render patch")},
	{"GHSA-945r-hp2m-928m", ensureWork, operation(24, "delete volume file")},
	{"GHSA-9m66-74x3-5mwr", ensureWork, operation(25, "upload container file")},
	{"GHSA-wmqj-wr9q-327p", ensureWork, operation(26, "container logs")},
	{"GHSA-5vjv-73wr-rf79", ensureWork, operation(27, "list backup objects")},
	{"GHSA-wcp5-g62q-jfr9", ensureWork, operation(28, "extract archive")},
	{"GHSA-2gq3-9q77-8hgv", ensureWork, operation(29, "backup prefix org-a/../org-b")},
	{"GHSA-vm5p-43qh-7pmq", ensureWork, operation(30, "database backup")},
	{"GHSA-f6x8-vfwh-8hjr", ensureWork, operation(31, "test backup destination")},
	{"GHSA-5mqv-h2xh-fvhg", ensureWork, revisionField(96, "config file app.conf")},
	{"GHSA-cj2c-9jx8-j427", ensureWork, mountField(90, "host path /srv/files")},
	{"GHSA-jrg5-2gj5-h827", ensureWork, mountField(91, "bind /var/lib")},
	{"GHSA-qcf5-jjjp-7794", volumeWork, func(input *agentv1.WorkInput) { smuggle(input.GetEnsureVolume(), 90, "file content") }},
	{"GHSA-6693-xv3f-69px", buildWork, buildField(99, "ssh host git.example.test")},
	{"GHSA-7wmr-57mg-h5q6", ensureWork, revisionField(90, "schedule */5 * * * *")},
	{"GHSA-22pq-hhxw-773w", ensureWork, revisionField(91, "scheduled job command")},
	{"GHSA-qh6h-669j-77rw", ensureWork, revisionField(92, "command sh -c date")},
	{"GHSA-v2pj-9x4j-7hcj", ensureWork, revisionField(93, "ssh key reference")},
	{"GHSA-3w2c-jfr2-9pg9", ensureWork, revisionField(94, "synthetic-canary private key")},
	{"GHSA-24mp-fc9q-c884", ensureWork, revisionField(95, "init script 001.sql")},
	{"GHSA-72vm-7pc2-x95w", ensureWork, settingsField(90, "cron */5 * * * *")},
	{"GHSA-234r-xrrg-m8f3", ensureWork, settingsField(91, "interpolate ${HOST_VALUE}")},
	{"GHSA-h5xw-7xvp-xrxr", ensureWork, settingsField(92, "privileged")},
	{"GHSA-8g8g-9pv7-8jmg", ensureWork, settingsField(93, "cap_add SYS_ADMIN")},
	{"GHSA-fccf-j7qf-2xp9", ensureWork, settingsField(94, "docker args --pid=host")},
	{"GHSA-gjqq-6r35-w3r8", ensureWork, settingsField(95, "lifecycle.pre-update label")},
	{"GHSA-8m32-h7qx-8r79", ensureWork, func(input *agentv1.WorkInput) { input.GetEnsureRevision().ApplicationId = "web" }},
	{"GHSA-r73h-qr3p-hf7f", ensureWork, func(input *agentv1.WorkInput) { input.GetEnsureRevision().RevisionId = "rv-42" }},
	{"GHSA-j329-jw7j-rxjm", ensureWork, func(input *agentv1.WorkInput) { input.GetEnsureRevision().ServiceId = "db" }},
	{"GHSA-jj6h-388v-9rwm", ensureWork, func(input *agentv1.WorkInput) { input.GetEnsureRevision().PlacementId = "swarm-manager-1" }},
	{"GHSA-ccp8-v65g-m526", ensureWork, func(input *agentv1.WorkInput) { input.GetEnsureRevision().Volumes[0].ClaimId = "my-project" }},
	{"GHSA-fcgq-jjfg-hrhj", retireWork, func(input *agentv1.WorkInput) { input.GetRetireRevision().ServiceId = "web" }},
	{"GHSA-w223-vw9m-4f9c", volumeWork, func(input *agentv1.WorkInput) { input.GetEnsureVolume().ClaimId = "pgdata" }},
	{"GHSA-x3g8-6v8j-rm56", volumeWork, func(input *agentv1.WorkInput) { input.GetEnsureVolume().OwnerServiceId = "libSQL production" }},
	{"GHSA-9x85-7gxq-fcr3", buildWork, func(input *agentv1.WorkInput) { input.GetRunBuild().ArtifactId = "web" }},
	{"GHSA-qxcw-cx35-2hrw", buildWork, func(input *agentv1.WorkInput) {
		input.GetRunBuild().SourceConnectionId = "https://git.example.test/team/web.git"
	}},
	{"GHSA-w6r4-f26v-8g36", buildWork, func(input *agentv1.WorkInput) {
		input.GetRunBuild().Destination.CredentialVersionId = "registry-login"
	}},
	{"GHSA-3frc-cfh9-ch2c", buildWork, buildField(90, "branch main;id")},
	{"GHSA-cg8g-x23v-5fw8", buildWork, buildField(91, "compose branch main")},
	{"GHSA-5cg9-38qj-8mc3", buildWork, buildField(92, "repository url ssh://git.example.test/team/web.git")},
	{"GHSA-grrj-6xrh-j6vp", buildWork, buildField(93, "workspace/web")},
	{"GHSA-x2p2-qq8g-2mqq", buildWork, buildField(94, "provider base url http://git.internal.test")},
	{"GHSA-qx24-jhwj-8w6x", buildWork, buildField(95, "synthetic-canary access token")},
	{"GHSA-98j8-6vjr-c3xw", buildWork, buildField(96, "publish directory ../../")},
	{"GHSA-8r5w-vqjr-8c44", buildWork, buildField(97, "compose path ../docker-compose.yml")},
	{"GHSA-x2r4-3gv4-jv6x", buildWork, buildField(98, "compose discovery ../docker-compose.yml")},
}

func TestCriticalAdvisoryWorkInput(t *testing.T) {
	for _, tc := range advisoryWorkInputs {
		t.Run("CT-POL-01/"+tc.id, func(t *testing.T) {
			control := tc.work()
			wire, err := Canonical(control)
			if err != nil {
				t.Fatal(err)
			}
			input, err := DecodeEnvelopeInput(wire)
			kind, kindErr := InputAction(input)
			if err != nil || kindErr != nil {
				t.Fatalf("control work rejected: %v, %v", err, kindErr)
			}
			attack := Clone(control)
			tc.change(attack)
			wire, err = proto.Marshal(attack)
			if err != nil {
				t.Fatal(err)
			}
			input, err = DecodeEnvelopeInput(wire)
			if !errors.Is(err, ErrNonCanonical) {
				t.Fatalf("advisory work input decoded: %v", err)
			}
			if _, err := InputAction(input); !errors.Is(err, ErrNonCanonical) {
				t.Fatalf("rejected input still yields an action: %v", err)
			}
			t.Logf("work derived from action %d rejected as %v; no action decoded", kind, ErrNonCanonical)
		})
	}
}

// exposedAction returns a catalog action that matches feature or that the codec cannot map.
func exposedAction(feature *regexp.Regexp) string {
	for number, name := range agentv1.Action_name {
		if _, err := actionKind(agentv1.Action(number)); feature.MatchString(name) || (number != 0 && err != nil) {
			return name
		}
	}
	return ""
}

func TestCriticalAdvisoryUnsupportedWork(t *testing.T) {
	undefined := agentv1.Action(len(agentv1.Action_name))
	for _, tc := range []struct {
		id      string
		feature *regexp.Regexp
	}{
		{"GHSA-5cvm-v3wv-2gw3", regexp.MustCompile(`COMMAND|SHELL|SCRIPT|EXEC`)},
		{"GHSA-9889-w3j8-rm22", regexp.MustCompile(`CREDENTIAL|PASSWORD|(GET|READ|LIST|EXPORT)_SECRET`)},
		{"GHSA-9f4v-6m79-92m8", regexp.MustCompile(`REMOTE|RELAY|EXEC|PROXY`)},
	} {
		t.Run("CT-UNSUP-01/"+tc.id, func(t *testing.T) {
			if name := exposedAction(tc.feature); name != "" {
				t.Fatalf("agent action catalog exposes or cannot map %s", name)
			}
			if _, err := actionKind(undefined); !errors.Is(err, ErrNonCanonical) {
				t.Fatalf("undefined action %d accepted: %v", undefined, err)
			}
			attack := ensureWork()
			operation(protowire.Number(11+int(undefined)), "unsupported operation")(attack)
			wire, err := proto.Marshal(attack)
			if err != nil {
				t.Fatal(err)
			}
			if input, err := DecodeEnvelopeInput(wire); !errors.Is(err, ErrNonCanonical) || proto.Size(input) != 0 {
				t.Fatalf("unsupported operation decoded: %v, %v", input, err)
			}
			t.Logf("%d catalog actions match none of %s; action %d and its work input rejected as %v",
				len(agentv1.Action_name)-1, tc.feature, undefined, ErrNonCanonical)
		})
	}
}
