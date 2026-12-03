package plans

import (
	"context"
	"crypto/sha256"
	"encoding/json"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

// TailnetBinding reads the optional tailnet account from the registered ServerPlan.
func TailnetBinding(action model.Action, input json.RawMessage) work.ID {
	if action != "planServerAdd" {
		return work.ID{}
	}
	var body struct {
		ProviderAccountRef work.ID
		Spec               struct {
			Network struct{ Provider string }
		}
	}
	if json.Unmarshal(input, &body) != nil || body.Spec.Network.Provider != "tailscale" {
		return work.ID{}
	}
	return body.ProviderAccountRef
}

type TailnetWorkPreparer interface {
	PrepareTailnetWork(context.Context, model.Operation, work.ID, work.ID) error
}

func TailnetJoinIntent(scope model.ScopeRef, target work.ID, operation model.OperationID) ports.ActionIntent {
	hash := sha256.New()
	_, _ = hash.Write([]byte("codename/tailnet-join-claim/v1/"))
	operationID := work.ID(operation)
	_, _ = hash.Write(operationID[:])
	var digest work.Digest
	copy(digest[:], hash.Sum(nil))
	return ports.ActionIntent{
		Action: "issueTailnetJoin", Digest: digest, Resource: ports.ScopedResource{
			Scope: scope, Resource: work.ResourceRef{ID: target},
		},
	}
}
