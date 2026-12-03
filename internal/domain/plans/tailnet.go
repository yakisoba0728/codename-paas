package plans

import (
	"crypto/sha256"

	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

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
