package buildkit

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

type recoveryDocker struct {
	prefix, chain     string
	removed, commands []string
}

func (f *recoveryDocker) Run(_ context.Context, _ []byte, args ...string) (execargv.Result, error) {
	if slices.Contains(args, "label=codename.build") {
		if args[3] == "container" {
			owned := strings.Repeat("a", 64) + " " + f.prefix + strings.Repeat("b", 26)
			foreign := strings.Repeat("c", 64) + " labflow-" + strings.Repeat("b", 26)
			return execargv.Result{Stdout: []byte(owned + "\n" + foreign)}, nil
		}
		return execargv.Result{}, nil
	}
	if args[4] == "rm" {
		f.removed = append(f.removed, args[len(args)-1])
	}
	if slices.Contains(args, "--entrypoint=/usr/sbin/iptables") {
		return execargv.Result{Stdout: []byte("-N " + f.chain + "\n-N unowned-chain")}, nil
	}
	if slices.Contains(args, "--entrypoint=/bin/sh") {
		f.commands = append(f.commands, args[len(args)-1])
	}
	return execargv.Result{}, nil
}

func TestStartupRecoveryRemovesOwnedArtifactsBeforeClosingJournal(t *testing.T) {
	builder, _ := testBuild(t, new(argvFixture))
	builder.managed = true
	fixture := &recoveryDocker{prefix: builder.prefix, chain: builder.bridgePrefix() + "aaaaaaa"}
	builder.docker = fixture
	called := false
	err := builder.Recover(t.Context(), func(context.Context) error {
		called = true
		if !slices.Equal(fixture.removed, []string{strings.Repeat("a", 64)}) ||
			!slices.Contains(fixture.commands, fixture.chain) ||
			!slices.Contains(fixture.commands, builder.bridgePrefix()+"bbbbbbb") ||
			slices.Contains(fixture.commands, "unowned-chain") {
			t.Fatalf("정리와 저널 종료 순서 또는 소유권 불일치: %v, %v", fixture.removed, fixture.commands)
		}
		return nil
	})
	if !called || err != nil || !builder.isolation.recovered || builder.isolation.ready.Load() {
		t.Fatalf("기동 복구 상태 불일치: called=%t err=%v", called, err)
	}
}
