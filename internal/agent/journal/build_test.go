package journal

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/workcodec"
)

func TestBuilderJournalRecoversInterruptedBuildAndRequiresNewStep(t *testing.T) {
	t.Run("current", func(t *testing.T) { testInterruptedBuild(t, false) })
	t.Run("version 3", func(t *testing.T) { testInterruptedBuild(t, true) })
}

func testInterruptedBuild(t *testing.T, legacy bool) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "journal.sqlite")
	j, err := Open(ctx, path, agentID)
	check(t, err)
	build := envelope()
	build.Role, build.Action, build.Step = workcodec.BuilderRole, workcodec.RunBuildWork, work.BuildStepStart
	build.Signature = []byte{1}
	delivery := workcodec.Clone(build)
	delivery.Action = workcodec.BuildDeliveryWork
	deliveryStep, _ := work.BuildDeliveryStep(work.BuildStepStart, 1, 0)
	delivery.Step = uint32(deliveryStep)
	result, _, err := j.Accept(ctx, delivery, "key")
	check(t, err)
	result.ReceiptPhase = workcodec.Completed
	check(t, j.Finish(ctx, delivery, result, "key"))
	build.ResourceFence++
	build.WorkDigest = append([]byte(nil), build.WorkDigest...)
	build.WorkDigest[0] ^= 1
	_, fresh, err := j.Accept(ctx, build, "key")
	check(t, err)
	if !fresh {
		t.Fatal("빌드 시도 수락 실패")
	}
	pending, fresh, err := j.Accept(ctx, build, "key")
	check(t, err)
	if fresh || pending.ReceiptPhase != workcodec.Accepted || pending.ReportProof.JournalCounter != 3 {
		t.Fatalf("복구 전에 빌드 수락과 순번을 보존하지 않음: %v", pending)
	}
	if legacy {
		_, err = j.db.ExecContext(ctx, "ALTER TABLE effect DROP COLUMN run_build; PRAGMA user_version=3")
		check(t, err)
	}
	check(t, j.Close())

	j, err = Open(ctx, path, agentID)
	check(t, err)
	t.Cleanup(func() { check(t, j.Close()) })
	check(t, j.RecoverInterruptedBuilds(ctx, 1, 1, "key"))
	check(t, j.RecoverInterruptedBuilds(ctx, 1, 1, "key"))
	receipt, fresh, err := j.Accept(ctx, build, "key")
	check(t, err)
	if fresh || receipt.ReceiptPhase != workcodec.Completed || receipt.Code != string(errcode.RUN002) ||
		receipt.Attempt != 1 || receipt.ObservedGeneration != 1 || !slices.Equal(receipt.ResourceIds, []string{resourceID}) ||
		receipt.ReportProof.JournalCounter != 4 {
		t.Fatalf("중단 시도의 완료 영수증 불일치: %v", receipt)
	}
	build.Attempt, build.Sequence, build.LeaseFence = 2, 2, 2
	receipt, fresh, err = j.Accept(ctx, build, "key")
	check(t, err)
	if fresh || receipt.ReceiptPhase != workcodec.Completed || receipt.Attempt != 1 {
		t.Fatal("이미 완료한 단계에서 빌드를 재실행함")
	}
	build.Step, build.Attempt, build.Sequence, build.ResourceFence = uint32(work.NextBuildStep(work.BuildStepStart)), 1, 3, 3
	receipt, fresh, err = j.Accept(ctx, build, "key")
	check(t, err)
	if !fresh || receipt.ReceiptPhase != workcodec.Accepted {
		t.Fatal("새 빌드 단계를 수락하지 않음")
	}
	receipt.ReceiptPhase, receipt.ObservedGeneration = workcodec.Completed, build.ResourceGeneration
	receipt.ResourceIds = []string{resourceID}
	check(t, j.Finish(ctx, build, receipt, "key"))
	id, err := work.ParseID(resourceID)
	check(t, err)
	applied, err := j.LastApplied(ctx, id)
	check(t, err)
	if applied.OperationID != (work.ID{}) {
		t.Fatalf("빌드 완료가 런타임 적용 상태를 변경함: %+v", applied)
	}
}

func TestBuilderJournalRecoveryLeavesWorkloadAlone(t *testing.T) {
	j, err := Open(t.Context(), filepath.Join(t.TempDir(), "journal.sqlite"), agentID)
	check(t, err)
	t.Cleanup(func() { check(t, j.Close()) })
	work := envelope()
	work.Role, work.Signature = workcodec.WorkloadRole, []byte{1}
	_, _, err = j.Accept(t.Context(), work, "key")
	check(t, err)
	check(t, j.RecoverInterruptedBuilds(t.Context(), 1, 1, "key"))
	state, err := j.Snapshot(t.Context())
	check(t, err)
	if state.Counter != 1 {
		t.Fatalf("빌더 복구가 빌드 외 영수증을 생성함: %d", state.Counter)
	}
}
