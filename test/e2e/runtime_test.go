//go:build linux && e2e && integration

package e2e

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/testkit"
)

func TestServeDockerRuntime(t *testing.T) {
	fixtureDir(t)
	ctx := fixtureContext(t)
	_, nodes := testkit.DinDWithOptions(t, testkit.DinDOptions{Prefix: "cn-r6c-", UnixSocket: true})
	engine, err := nodes[0].NewClient()
	require(t, err)
	t.Cleanup(func() { require(t, engine.Close()) })

	config := struct {
		Role           string  `json:"role"`
		Runtime        string  `json:"runtime"`
		InstallationID work.ID `json:"installationId"`
		TargetID       work.ID `json:"targetId"`
		AgentID        work.ID `json:"agentId"`
		DockerSocket   string  `json:"dockerSocket"`
	}{
		Role: "workload", Runtime: "docker", InstallationID: work.ID{1}, TargetID: work.ID{2}, AgentID: work.ID{3},
		DockerSocket: strings.TrimPrefix(engine.DaemonHost(), "unix://"),
	}
	require(t, json.NewEncoder(os.Stdout).Encode(config))
	<-ctx.Done()
}
