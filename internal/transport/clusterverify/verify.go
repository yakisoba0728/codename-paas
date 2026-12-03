// Package clusterverify connects the API to the cluster verifier in the agent binary.
package clusterverify

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"path/filepath"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/execargv"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

const Command = "verify-cluster"
const MaxRequest = 1 << 20

type Request struct {
	Installation work.ID
	Target       runtime.TargetRef
	Account      jsontext.Value
	Routing      jsontext.Value
	Evidence     jsontext.Value
}

type verifier struct {
	binary  string
	request Request
}

func New(binary string, request Request) runtime.ClusterVerifier {
	return verifier{binary: binary, request: request}
}

func (v verifier) VerifyCluster(ctx context.Context, target runtime.TargetRef) (runtime.CapabilitySet, error) {
	if target != v.request.Target {
		return runtime.CapabilitySet{}, errcode.RES001
	}
	process, err := execargv.Approve(execargv.Policy{
		Path: v.binary, Directory: filepath.Dir(v.binary), Timeout: 25 * time.Second, MaxOutput: 16 << 10,
		AllowArgs: func(args []string) bool { return len(args) == 1 && args[0] == Command },
	})
	if err != nil {
		return runtime.CapabilitySet{}, err
	}
	encoded, err := json.Marshal(v.request)
	if err != nil {
		return runtime.CapabilitySet{}, err
	}
	reply, err := process.Run(ctx, encoded, Command)
	if err != nil {
		return runtime.CapabilitySet{}, err
	}
	var capability runtime.CapabilitySet
	if err := json.Unmarshal(reply.Stdout, &capability, json.RejectUnknownMembers(true)); err != nil || capability.Runtime != target.Kind {
		return runtime.CapabilitySet{}, errcode.RUN002
	}
	return capability, nil
}
