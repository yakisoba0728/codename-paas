package postgres

import (
	"testing"

	"github.com/codename-dev/codename/internal/domain/releases"
	"github.com/codename-dev/codename/internal/platform/work"
)

func TestConnectorCommandsSettleOnlyAfterTheWorkThatEstablishedThem(t *testing.T) {
	cluster := work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{1}, AgentID: work.ID{2}}
	other := work.TargetRef{Kind: work.RuntimeKubernetes, TargetID: work.ID{3}, AgentID: work.ID{4}}
	server := work.TargetRef{Kind: work.RuntimeDocker, TargetID: work.ID{5}, AgentID: work.ID{6}}
	token := func(target work.TargetRef, sequence work.StepNumber, phase releases.Phase) releases.Token {
		return releases.Token{OperationID: work.ID{7}, Sequence: sequence, Target: target, Phase: phase}
	}
	run := func(last releases.Result, current releases.Command) *releases.Run {
		return &releases.Run{Results: []releases.Result{last}, Current: &current}
	}
	done := func(target work.TargetRef, sequence work.StepNumber, phase releases.Phase) releases.Result {
		return releases.Result{Token: token(target, sequence, phase), Effect: releases.Succeeded}
	}
	next := func(target work.TargetRef, sequence work.StepNumber, phase releases.Phase) releases.Command {
		return releases.Command{Token: token(target, sequence, phase)}
	}
	retiring := next(cluster, 6, releases.Retire)
	retiring.Retiring = releases.Revision{ID: work.ID{8}}
	restart := next(cluster, 2, releases.Verify)
	restart.Restart = true
	failed := done(cluster, 1, releases.Prepare)
	failed.Effect = releases.Failed
	for name, tc := range map[string]struct {
		run  *releases.Run
		want bool
	}{
		"verify after the candidate was prepared":      {run(done(cluster, 1, releases.Prepare), next(cluster, 2, releases.Verify)), true},
		"drain after the selector serves the revision": {run(done(cluster, 4, releases.VerifyServing), next(cluster, 5, releases.Drain)), true},
		"drain after the selector went back":           {run(done(cluster, 5, releases.RestoreSelector), next(cluster, 6, releases.Drain)), true},
		"retire when no earlier revision served":       {run(done(cluster, 5, releases.Drain), next(cluster, 6, releases.Retire)), true},
		"retire of an earlier revision":                {run(done(cluster, 5, releases.Drain), retiring), false},
		"verify after a failed prepare":                {run(failed, next(cluster, 2, releases.Verify)), false},
		"verify after another target prepared":         {run(done(other, 1, releases.Prepare), next(cluster, 2, releases.Verify)), false},
		"verify that skips a command":                  {run(done(cluster, 1, releases.Prepare), next(cluster, 3, releases.Verify)), false},
		"drain before the selector was verified":       {run(done(cluster, 4, releases.Shift), next(cluster, 5, releases.Drain)), false},
		"a server target":                              {run(done(server, 1, releases.Prepare), next(server, 2, releases.Verify)), false},
		"a restart":                                    {run(done(cluster, 1, releases.Prepare), restart), false},
		"a shift":                                      {run(done(cluster, 2, releases.Verify), next(cluster, 3, releases.Shift)), false},
		"a selector check":                             {run(done(cluster, 3, releases.Shift), next(cluster, 4, releases.VerifyServing)), false},
		"no earlier result":                            {&releases.Run{Current: &releases.Command{Token: token(cluster, 1, releases.Verify)}}, false},
	} {
		if got := settlesWithoutNodeWork(tc.run); got != tc.want {
			t.Errorf("%s: settles without node work = %t, want %t", name, got, tc.want)
		}
	}
}
