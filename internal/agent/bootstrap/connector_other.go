//go:build !linux

package bootstrap

import "github.com/codename-dev/codename/internal/platform/errcode"

func (config RuntimeConfig) openEdgeConnector() (*edgeConnector, error) {
	if config.Edge.Connector != nil {
		return nil, errcode.RUN001
	}
	return nil, nil
}
