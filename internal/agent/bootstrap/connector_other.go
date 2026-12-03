//go:build !linux

package bootstrap

import (
	"io"

	"github.com/codename-dev/codename/internal/platform/errcode"
)

func connectorTokenInput([]string, io.Reader) error { return errcode.RUN001 }

func (config RuntimeConfig) openEdgeConnector() (*edgeConnector, error) {
	if config.Edge.Connector != nil {
		return nil, errcode.RUN001
	}
	return nil, nil
}
