package recovery_test

import (
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/work"
)

type subjectVector struct {
	event recovery.EventKind
	key   recovery.SubjectKey
	path  string
}

func subjectVectors() []subjectVector {
	org := work.ID{3}
	project := work.ID{4}
	agent := work.ID{5}
	orgPath := "org/" + org.String()
	userPath := "user/" + operator.String()
	nodePath := orgPath + "/node/" + agent.String()
	return []subjectVector{
		{recovery.TrustAdvanced, recovery.SubjectKey{Kind: recovery.SubjectInstallation, ID: installation}, "installation/" + installation.String()},
		{recovery.AccountDisabled, recovery.SubjectKey{Kind: recovery.SubjectAccount, User: operator}, userPath},
		{recovery.AccountDeleted, recovery.SubjectKey{Kind: recovery.SubjectAccount, User: operator}, userPath},
		{recovery.SessionRevoked, recovery.SubjectKey{Kind: recovery.SubjectSession, User: operator, ID: installation}, userPath + "/session/" + installation.String()},
		{recovery.RoleRemoved, recovery.SubjectKey{Kind: recovery.SubjectMembership, Organization: org, User: operator}, orgPath + "/member/" + operator.String()},
		{recovery.RoleRemoved, recovery.SubjectKey{Kind: recovery.SubjectProjectGrant, Organization: org, Project: project, User: operator}, orgPath + "/project/" + project.String() + "/grant/" + operator.String()},
		{recovery.TokenRevoked, recovery.SubjectKey{Kind: recovery.SubjectToken, Organization: org, ID: installation}, orgPath + "/token/" + installation.String()},
		{recovery.CertificateRevoked, recovery.SubjectKey{Kind: recovery.SubjectNode, Organization: org, Agent: agent}, nodePath},
		{recovery.CertificateRevoked, recovery.SubjectKey{Kind: recovery.SubjectCertificate, Organization: org, Agent: agent, Serial: "000af0"}, nodePath + "/cert/000af0"},
		{recovery.ProviderRevoked, recovery.SubjectKey{Kind: recovery.SubjectProvider, Organization: org, ID: installation}, orgPath + "/provider/" + installation.String()},
	}
}

func TestCheckpointSubjectVectors(t *testing.T) {
	pub, sign := newSigningKey(t)
	for _, vector := range subjectVectors() {
		t.Run(string(vector.event)+"/"+string(vector.key.Kind), func(t *testing.T) {
			ref, err := vector.key.Ref()
			must(t, err)
			parsed, err := recovery.ParseSubjectRef(vector.path)
			must(t, err)
			if string(ref) != vector.path || parsed != vector.key {
				t.Fatalf("subject round trip differs: %q, %+v", ref, parsed)
			}
			entry, err := recovery.SignCheckpoint(recovery.Head{}, installation, 1, vector.event, ref, now, sign)
			must(t, err)
			must(t, recovery.VerifyChain(installation, recovery.Head{}, entry.Head, []recovery.Checkpoint{entry}, pub))
			if vector.key.Kind == recovery.SubjectProjectGrant &&
				entry.Digest.String() != "6f71190c0db5bb6e3145767a40a01c57888d202c1b991787926393a712e27c73" {
				t.Fatalf("digest for the 128-byte subject_ref = %s", entry.Digest)
			}
			wrongEvent := recovery.TrustAdvanced
			if vector.event == wrongEvent {
				wrongEvent = recovery.RoleRemoved
			}
			_, err = recovery.SignCheckpoint(recovery.Head{}, installation, 1, wrongEvent, ref, now, sign)
			requireError(t, err, recovery.ErrCheckpoint)
			entry.Kind = wrongEvent
			requireError(t, recovery.VerifyChain(installation, recovery.Head{}, entry.Head, []recovery.Checkpoint{entry}, pub), recovery.ErrCheckpoint)
		})
	}
}

func TestNoncanonicalSubjectRefs(t *testing.T) {
	id := "01234567-89ab-cdef-0123-456789abcdef"
	cert := "org/" + id + "/node/" + id + "/cert/"
	pub, sign := newSigningKey(t)
	entry, err := recovery.SignCheckpoint(recovery.Head{}, installation, 1, recovery.CertificateRevoked, recovery.SubjectRef(cert+"0a"), now, sign)
	must(t, err)
	for _, ref := range []string{
		"user/" + strings.ToUpper(id), "user/{" + id + "}", "user/" + strings.ReplaceAll(id, "-", ""),
		"user/" + id + "/", "user/ " + id, "user//" + id, "user/" + (work.ID{}).String(),
		cert, cert + "f", cert + "0F", cert + "0g", cert + strings.Repeat("ab", 21), strings.Repeat("x", 257),
	} {
		_, err := recovery.ParseSubjectRef(ref)
		requireError(t, err, recovery.ErrCheckpoint)
		entry.Subject = recovery.SubjectRef(ref)
		requireError(t, recovery.VerifyChain(installation, recovery.Head{}, entry.Head, []recovery.Checkpoint{entry}, pub), recovery.ErrCheckpoint)
	}
	_, err = recovery.SignCheckpoint(recovery.Head{}, installation, 1, recovery.TrustAdvanced,
		recovery.SubjectRef("installation/"+operator.String()), now, sign)
	requireError(t, err, recovery.ErrCheckpoint)
	_, err = (recovery.SubjectKey{Kind: recovery.SubjectAccount, User: operator, ID: installation}).Ref()
	requireError(t, err, recovery.ErrCheckpoint)
}

func FuzzSubjectRefRoundTrip(f *testing.F) {
	for _, vector := range subjectVectors() {
		f.Add(vector.path)
	}
	f.Add("org/../member/")
	f.Add(strings.Repeat("x", 257))
	f.Fuzz(func(t *testing.T, raw string) {
		key, err := recovery.ParseSubjectRef(raw)
		if err != nil {
			return
		}
		ref, err := key.Ref()
		must(t, err)
		if string(ref) != raw || len(ref) > 256 {
			t.Fatalf("noncanonical reference accepted: %q", raw)
		}
	})
}
