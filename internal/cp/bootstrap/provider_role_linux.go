//go:build linux

package bootstrap

import (
	"encoding/json"
	"os"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/cpipc"
)

func configuredSignedConnectors(store *postgres.Store, keys *workerSecretKeys, signer cpipc.Endpoint, relay *cpipc.Endpoint) (*signedConnectors, error) {
	path := os.Getenv("CODENAME_TUNNEL_CONNECTOR_EDGE_FILE")
	if path == "" {
		return nil, nil
	}
	body, err := readAPISecret(path, 4096)
	if err != nil {
		return nil, err
	}
	var edge connectorEdge
	if json.Unmarshal(body, &edge) != nil || edge.Organization == (work.ID{}) || edge.Group == (work.ID{}) ||
		edge.Server == (work.ID{}) || !edge.Origin.IsGlobalUnicast() || edge.Origin.IsPrivate() {
		return nil, cpipc.ErrConfig
	}
	if relay == nil {
		return nil, cpipc.ErrConfig
	}
	connectorSigner, err := cpipc.NewSignerClient(signer)
	if err != nil {
		return nil, err
	}
	publish, err := cpipc.NewEdgeWorkClient(*relay)
	if err != nil {
		return nil, err
	}
	return &signedConnectors{store: store, currentKeys: keys.current.Load, signer: connectorSigner, publish: publish, edge: edge}, nil
}
