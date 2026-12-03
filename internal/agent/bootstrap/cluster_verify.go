package bootstrap

import (
	"context"
	"encoding/json/v2"
	"io"

	kubeexec "github.com/codename-dev/codename/internal/adapters/kubernetes"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
	"github.com/codename-dev/codename/internal/transport/clusterverify"
)

// VerifyCluster runs the connector's capability checks using the registered service account.
func VerifyCluster(ctx context.Context, input io.Reader, output io.Writer) error {
	body, err := io.ReadAll(io.LimitReader(input, clusterverify.MaxRequest+1))
	if err != nil || len(body) > clusterverify.MaxRequest {
		return errcode.RUN002
	}
	strict := json.RejectUnknownMembers(true)
	var request clusterverify.Request
	if err := json.Unmarshal(body, &request, strict); err != nil {
		return err
	}
	if request.Installation == (work.ID{}) || request.Target.Kind != work.RuntimeKubernetes ||
		request.Target.TargetID == (work.ID{}) || request.Target.AgentID == (work.ID{}) {
		return errcode.RUN002
	}
	var account kubeexec.ServiceAccount
	var routing kubeexec.Config
	var evidence kubeexec.Evidence
	if json.Unmarshal(request.Account, &account, strict) != nil ||
		json.Unmarshal(request.Routing, &routing, strict) != nil ||
		json.Unmarshal(request.Evidence, &evidence, strict) != nil {
		return errcode.RUN002
	}
	routing.Target, routing.Installation = request.Target, request.Installation
	routing.Evidence = func(context.Context, runtime.TargetRef) kubeexec.Evidence { return evidence }
	executor, err := kubeexec.OpenServiceAccount(ctx, account, routing)
	if err != nil {
		return err
	}
	capability, err := executor.VerifyCluster(ctx, request.Target)
	if err != nil {
		return err
	}
	capability.KubernetesNodeLabels = nil
	return json.MarshalWrite(output, capability)
}
