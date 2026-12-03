package agentwire

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	CloudflaredCheck  = "check"
	CloudflaredEnsure = "ensure"
	CloudflaredStop   = "stop"
	CloudflaredKeep   = "retire-previous"
)

// CloudflaredRequest travels over the approved local agent process's stdin.
type CloudflaredRequest struct {
	Action                                                     string
	Socket, Network, TokenDirectory                            string
	Installation, Organization, Server, Group, Tunnel, Version work.ID
	Token                                                      []byte
}

type CloudflaredConnector struct {
	ID      string
	Current bool
}

type CloudflaredResponse struct {
	Pending    bool
	Connectors []CloudflaredConnector
}

// CloudflaredConnectorID reads the bounded readiness response from the container's loopback port.
func CloudflaredConnectorID(ctx context.Context, addr netip.AddrPort) (string, error) {
	if addr.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || addr.Port() == 0 {
		return "", errcode.TUN001
	}
	transport := &http.Transport{DisableKeepAlives: true}
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr.String()+"/ready", nil)
	if err != nil {
		return "", errcode.TUN001
	}
	response, err := client.Do(req)
	if err != nil {
		return "", errcode.TUN001
	}
	defer func() { _ = response.Body.Close() }()
	var ready struct {
		ConnectorID string `json:"connectorId"`
	}
	if response.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&ready) != nil {
		return "", errcode.TUN001
	}
	return ready.ConnectorID, nil
}
