//go:build integration

package postgres_test

import (
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func TestDockerPrepareReceiptBindingOnlyAllowsItsAuthorizedRetry(t *testing.T) {
	ctx, _, dsns := releasedOCIFixture(t, (work.Digest{0x74}).String())
	installation := work.ID{6: 0x40, 8: 0x80, 15: 1}
	org, op := mustID(t, historyOrg), mustID(t, historyOwn)
	worker, err := postgres.OpenWorker(ctx, dsns["worker"], installation, 2, time.Minute)
	require(t, err)
	defer worker.Close()
	key := ports.StepKey{OrganizationID: org, OperationID: ports.OperationID(op), TrustGeneration: 1}
	source, err := worker.DockerStepSource(ctx, key)
	require(t, err)
	actor, err := model.NewSubject(model.SubjectID(newFixtureID(t)), model.SubjectSystem)
	require(t, err)
	scope, err := model.NewTenantScope(actor, work.ScopeEnvironment, model.ScopeRef{InstallationID: installation,
		OrganizationID: org, ProjectID: source.Project, EnvironmentID: source.Environment})
	require(t, err)
	plan := releases.Plan{OperationID: op, Generation: work.Generation(source.Generation), Fence: 1, Deployments: []releases.Deployment{{
		PlacementID: source.Placement, Revision: releases.Revision{ID: source.Revision, Digest: source.ImageDigest},
		Targets: []releases.Target{{Ref: work.TargetRef{Kind: work.RuntimeDocker, TargetID: source.Target, AgentID: source.Agent},
			ResourceID: source.Resource, HostID: source.Server}},
	}}}
	require(t, worker.StartAdoptableRollout(ctx, scope, source.Application, plan))
	var prepare releases.Command
	require(t, worker.UpdateRollout(ctx, scope, source.Application, func(state *releases.State) error {
		var pending bool
		var err error
		prepare, pending, err = state.Next(op)
		if !pending || prepare.Token.Phase != releases.Prepare {
			t.Fatal("승인된 롤아웃에 대기 중인 Docker 준비 명령이 없습니다")
		}
		return err
	}))
	_, physical := work.DockerPullSteps(key.Step, false)
	_, retry := work.DockerPullSteps(key.Step, true)
	delivery, _ := work.DockerSecretStep(physical, 0)
	bind := func(cmd releases.Command, receipt releases.ReceiptBinding) error {
		return worker.BindRolloutReceipt(ctx, scope, source.Application, cmd, receipt)
	}
	receipt := releases.ReceiptBinding{Step: physical, Digest: work.Digest{1}, ResourceID: source.Resource,
		Generation: work.Generation(source.Generation), Target: source.Target, Agent: source.Agent}
	missing := receipt
	missing.Digest = work.Digest{}
	expectCode(t, bind(prepare, missing), errcode.WORK001)
	otherToken := prepare
	otherToken.Token.OperationID = newFixtureID(t)
	expectCode(t, bind(otherToken, receipt), errcode.WORK001)
	otherOrdinal := receipt
	otherOrdinal.RestartOrdinal++
	expectCode(t, bind(prepare, otherOrdinal), errcode.WORK001)
	require(t, bind(prepare, receipt))
	for _, invalidStep := range []work.StepNumber{delivery, retry + 1} {
		invalid := receipt
		invalid.Step = invalidStep
		expectCode(t, bind(prepare, invalid), errcode.WORK001)
	}
	replacement := receipt
	replacement.Step, replacement.Digest = retry, work.Digest{2}
	require(t, bind(prepare, replacement))
	require(t, bind(prepare, replacement))
	expectCode(t, bind(prepare, receipt), errcode.WORK001)
	expectCode(t, worker.SettleRollout(ctx, scope, source.Application, key, 0, releases.Result{
		Token: prepare.Token, Effect: releases.Succeeded, ObservedAt: time.Now(),
	}), errcode.WORK001)
	require(t, worker.UpdateRollout(ctx, scope, source.Application, func(state *releases.State) error {
		command := state.Run.Current
		if command == nil || command.Token != prepare.Token || command.Receipt == nil || *command.Receipt != replacement {
			t.Fatal("잘못된 단계나 수동 완료가 저장된 재시도 영수증 결속을 바꿨습니다")
		}
		return nil
	}))
}
