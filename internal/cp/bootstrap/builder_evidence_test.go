package bootstrap

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/agentwire"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func TestBuilderReceiptRequiresMatchingSignedEnvelope(t *testing.T) {
	now := time.Now().UTC()
	authority, row, intent := builderEvidenceFixture(t, now)
	_, input, err := authority.verifySignedBuilderEnvelope(row, intent)
	if err != nil {
		t.Fatal(err)
	}
	receipt := &agentwire.Receipt{ReceiptPhase: agentwire.Completed}
	agentwire.RecordVerifiedBuild(receipt, &work.VerifiedBuild{Source: work.ID{8},
		Repository: "12", Ref: "refs/heads/main", Commit: strings.Repeat("a", 40), Image: work.Digest{1}, VerifiedAt: now})
	if _, err := matchVerifiedBuild(input, receipt, intent.Issued, now); err != nil {
		t.Fatal(err)
	}
	receipt.VerifiedGitBuild.VerifiedCommit = strings.Repeat("b", 40)
	if _, err := matchVerifiedBuild(input, receipt, intent.Issued, now); !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("다른 커밋의 증거를 거부하지 않음: %v", err)
	}
	withoutPolicy := intent
	withoutPolicy.Policy = 0
	if _, _, err := authority.verifySignedBuilderEnvelope(row, withoutPolicy); !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("정책 세대가 없는 작업을 거부하지 않음: %v", err)
	}
	intent.Signature[0] ^= 1
	if _, _, err := authority.verifySignedBuilderEnvelope(row, intent); !errors.Is(err, cpipc.ErrDenied) {
		t.Fatalf("바뀐 서명을 거부하지 않음: %v", err)
	}
}

func builderEvidenceFixture(t *testing.T, now time.Time) (agentAuthorityTx, postgres.CommittedNodeReceipt, postgres.SignedBuildIntent) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	authority := agentAuthorityTx{now: now, scope: postgres.AgentScope{Installation: work.ID{1}, Org: work.ID{2}, Agent: work.ID{3}},
		row: postgres.AgentIdentityRow{Target: work.ID{4}, Trust: 1, Enrollment: 1},
		key: postgres.WorkSigningKeyRow{ID: "key", Public: [32]byte(public), NotBefore: now.Add(-time.Hour), Expires: now.Add(time.Hour)}}
	row := postgres.CommittedNodeReceipt{Operation: work.ID{5}, Resource: work.ID{6}, Step: 1, Sequence: 1, Attempt: 1,
		ResourceFence: 1, LeaseFence: 1, Generation: 1}
	raw, err := agentwire.EncodeRunBuild(agentwire.RunBuildInput{
		Pool: work.ID{7}, Artifact: row.Resource, Source: work.ID{8}, Ref: "refs/heads/main",
		RepositoryID: "12", Commit: strings.Repeat("a", 40),
	})
	if err != nil {
		t.Fatal(err)
	}
	input, err := agentwire.DecodeSignerInput(raw)
	if err != nil {
		t.Fatal(err)
	}
	intent := postgres.SignedBuildIntent{Input: raw, Project: work.ID{9}, Environment: work.ID{10},
		Nonce: [32]byte{1}, KeyID: "key", Issued: now.Add(-time.Second), Expires: now.Add(time.Second), Policy: 1}
	env, err := authority.buildReceiptEnvelope(row, intent, input)
	if err != nil {
		t.Fatal(err)
	}
	body, err := env.SigningInput(intent.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	row.WorkDigest, intent.Signature = env.WorkDigest, ed25519.Sign(private, body)
	return authority, row, intent
}
