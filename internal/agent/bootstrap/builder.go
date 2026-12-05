package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
	buildagent "github.com/codename-dev/codename/internal/builder/agent"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/workcodec"
)

const causeBudget = 1024

type BuilderRuntimeConfig struct {
	SealingKeyFile   string                `json:"sealingKeyFile"`
	SealingPublicKey string                `json:"sealingPublicKey"`
	DockerPath       string                `json:"dockerPath"`
	ArtifactDir      string                `json:"artifactDir"`
	ResourcePrefix   string                `json:"resourcePrefix"`
	CacheMaxMB       uint32                `json:"cacheMaxMB"`
	Egress           buildkit.EgressConfig `json:"egress"`
}

func (config RuntimeConfig) openBuilder() (RuntimeComponents, error) {
	if config.Builder == nil || config.Target.Kind != work.RuntimeDocker ||
		config.Edge != nil || config.Kubernetes != nil || config.DockerUplink != nil {
		return RuntimeComponents{}, errcode.AGENT001
	}
	settings := config.Builder
	status := config.builderStatus
	if status == nil {
		status = logBuilderIsolation
	}
	host, err := buildkit.New(buildkit.Config{
		DockerPath: settings.DockerPath, SocketPath: config.DockerSocket, ArtifactDir: settings.ArtifactDir,
		Managed: true, ResourcePrefix: settings.ResourcePrefix, CacheMaxMB: settings.CacheMaxMB, Egress: settings.Egress,
		IsolationStatus: status,
	})
	if err != nil {
		return RuntimeComponents{}, errcode.New(errcode.AGENT002, err)
	}
	return RuntimeComponents{builder: host, Executor: builderWork{admit: host.CheckAdmission}}, nil
}

func logBuilderIsolation(held bool, cause error) {
	if held {
		slog.Warn("builder isolation held", "cause", cause)
	} else {
		slog.Info("builder isolation verified")
	}
}

func (c RuntimeComponents) runBuilder(ctx context.Context, gateway string, output io.Writer) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	sweepBuildCheckouts(c.builder.ResourcePrefix())
	if err := c.builder.Recover(ctx, func(ctx context.Context) error {
		runner := c.session.runner
		return c.Journal.RecoverInterruptedBuilds(ctx, runner.Identity.TrustGeneration,
			runner.Identity.EnrollmentGeneration, runner.KeyID)
	}); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		done <- c.builder.ServeIsolation(ctx, func(err error) {
			_, _ = fmt.Fprintf(output, "builder reload subscription unavailable: %v\n", err)
		})
	}()
	err := c.session.run(ctx, gateway)
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		err = nil
	}
	stop()
	return errors.Join(err, <-done)
}

// sweepBuildCheckouts runs before the builder accepts work. A leftover
// checkout costs only disk space, so a failure is logged and does not stop the agent.
func sweepBuildCheckouts(prefix string) {
	removed, err := buildagent.SweepCheckouts(prefix)
	switch {
	case err != nil:
		slog.Warn("builder could not remove stale source checkouts", "removed", removed, "error", err)
	case removed > 0:
		slog.Info("builder removed stale source checkouts", "removed", removed)
	}
}

type builderWork struct {
	vault *buildMaterialVault
	admit func(context.Context) error
	build func(context.Context, runtime.VerifiedEnvelope) (runtime.Receipt, error)
}

func (builderWork) Capabilities(context.Context, runtime.TargetRef) (runtime.CapabilitySet, error) {
	return runtime.CapabilitySet{}, nil
}

func (builderWork) Observe(context.Context, runtime.TargetRef, runtime.ResourceRef) (runtime.Observation, error) {
	return runtime.Observation{}, runtime.ErrObservationOnly
}

func (b builderWork) Close() error {
	if b.vault != nil {
		return b.vault.Close()
	}
	return nil
}

func (b builderWork) Apply(ctx context.Context, envelope runtime.VerifiedEnvelope) (runtime.Receipt, error) {
	action := envelope.Action()
	if delivery, ok := action.(workcodec.BuildDelivery); ok && b.vault != nil {
		if err := b.vault.deliver(ctx, envelope, delivery); err != nil {
			return runtime.Receipt{Outcome: runtime.OutcomeRejected, Resource: action.Resource(), Code: string(errcode.RUN002)}, nil
		}
		return runtime.Receipt{Outcome: runtime.OutcomeObserved, Resource: action.Resource()}, nil
	}
	if action == nil || action.Kind() != work.ActionRunBuild {
		return runtime.Receipt{}, errcode.WORK001
	}
	resource := action.Resource()
	if err := b.admit(ctx); err != nil {
		return recordBuildFailure(ctx, envelope.Key(), resource, err), nil
	}
	if b.build == nil {
		return runtime.Receipt{Resource: resource, Outcome: runtime.OutcomeRejected, Code: string(errcode.RUN001)}, nil
	}
	result, err := b.build(ctx, envelope)
	if err != nil {
		return recordBuildFailure(ctx, envelope.Key(), resource, err), nil
	}
	return result, nil
}

// recordBuildFailure leaves the cause in the agent log. The receipt carries only the code.
func recordBuildFailure(ctx context.Context, key work.WorkKey, resource work.ResourceRef, err error) runtime.Receipt {
	result := buildFailure(resource, err)
	attrs := []any{"operation_id", key.OperationID.String(), "step", key.Step, "code", result.Code,
		"cause", redact.New().Text(err.Error(), causeBudget), "stderr", buildkit.FailureDiagnostic(err)}
	if result.Code == string(errcode.BUILD001) || result.Code == string(errcode.BUILD002) {
		attrs = append(attrs, "requirement", "F-BLD-007")
	}
	slog.WarnContext(ctx, "build failed", attrs...)
	return result
}

func buildFailure(resource work.ResourceRef, err error) runtime.Receipt {
	result := runtime.Receipt{Resource: resource, Code: string(errcode.RUN002)}
	switch {
	case errors.Is(err, buildkit.ErrBeforeSession) && !errors.Is(err, buildkit.ErrInput):
		result.Outcome = runtime.OutcomeRejected
	case errors.Is(err, buildkit.ErrBuildInterrupted), errors.Is(err, buildkit.ErrCleanup):
		result.Outcome = runtime.OutcomeObserved
	case errors.Is(err, buildkit.ErrIsolationHeld), errors.Is(err, buildkit.ErrDiskUnavailable), errors.Is(err, buildkit.ErrBuilderBusy), errors.Is(err, errBuildMaterial):
		result.Outcome = runtime.OutcomeRejected
	case errors.Is(err, buildkit.ErrInput):
		result.Outcome, result.Code = runtime.OutcomeRejected, string(errcode.RUN001)
	case errors.Is(err, buildkit.ErrBuildLimit):
		result.Outcome, result.Code = runtime.OutcomeObserved, string(errcode.BUILD002)
	case errors.Is(err, buildkit.ErrBuild), errors.Is(err, buildkit.ErrArchive):
		result.Outcome, result.Code = runtime.OutcomeObserved, string(errcode.BUILD001)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		result.Outcome = runtime.OutcomeObserved
	default:
		result.Outcome, result.Code = runtime.OutcomeObserved, string(errcode.PLATFORM001)
	}
	return result
}
