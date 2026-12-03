//go:build linux

package docker

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/moby/moby/api/types/container"
)

func TestCloudflaredStartsAndStopsScopedConnector(t *testing.T) {
	scope := CloudflaredScope{Installation: work.ID{1}, Organization: work.ID{2}, Server: work.ID{3}, Group: work.ID{4}, Tunnel: work.ID{5}}
	version := work.ID{6}
	id := work.ID{7}.String()
	address := netip.MustParseAddrPort("127.0.0.1:24567")
	c := &Cloudflared{network: "local-edge", directory: connectorTmpfsDirectory(t), readiness: func(_ context.Context, where netip.AddrPort) (string, error) {
		if where != address {
			t.Errorf("준비 확인 주소가 승인된 loopback 연결과 다름: %s", where)
		}
		return id, nil
	}}
	labels := cloudflaredLabels(scope)
	labels[connectorVersionLabel] = version.String()
	file := c.tokenFile(scope.Tunnel, version)
	name := "cn-cloudflared-" + version.String()
	state := cloudflaredInspectFixture(name, labels, file, "24567", false)
	running := cloudflaredInspectFixture(name, labels, file, "24567", true)
	list := get("/containers/json", `[{"Id":"connector-container"}]`)
	c.engine = fakeExecutor(t,
		get("/info", `{"SecurityOptions":["name=rootless"]}`),
		cloudflaredNetworkFixture(), cloudflaredNetworkFixture(),
		inspectedImage(cloudflaredImage),
		exchange{method: "GET", path: "/containers/" + name + "/json", status: 404, body: `{"message":"missing"}`},
		cloudflaredCreateFixture(t, file, name),
		state, mutate("POST", "/containers/connector-container/start", ""),
		list, running,
		list, running,
		mutate("POST", "/containers/connector-container/stop", ""),
		mutate("DELETE", "/containers/connector-container", ""),
	).engine
	if err := c.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := c.Start(t.Context(), scope, version, func(context.Context) error {
		return StageConnectorToken(c.directory, scope.Tunnel, version, []byte("synthetic-connector-token"))
	}); err != nil {
		t.Fatal(err)
	}
	connectors, err := c.ObserveConnectors(t.Context(), scope, version)
	if err != nil || len(connectors) != 1 || connectors[0] != (RunningConnector{ID: id, Current: true}) {
		t.Fatalf("준비된 커넥터가 확인되지 않음: %v, %v", connectors, err)
	}
	if err := c.Stop(t.Context(), scope, work.ID{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("토큰 파일이 제거되지 않음: %v", err)
	}
}

func cloudflaredNetworkFixture() exchange {
	return get("/networks/local-edge", `{"Id":"edge-network-id","Driver":"bridge","Scope":"local"}`)
}

func cloudflaredInspectFixture(name string, labels map[string]string, file, port string, running bool) exchange {
	return get("/containers/connector-container/json", encode(map[string]any{
		"Id": "connector-container", "Name": "/" + name, "Image": "image-id",
		"Config": map[string]any{"Labels": labels, "User": connectorUser, "Cmd": connectorCommand(),
			"Entrypoint": []string{"/usr/local/bin/cloudflared"}},
		"HostConfig": map[string]any{"NetworkMode": "edge-network-id", "ReadonlyRootfs": true,
			"LogConfig": map[string]string{"Type": "none"}, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges=true"},
			"Mounts": []any{map[string]any{"Type": "bind", "Source": file, "Target": connectorMountPath, "ReadOnly": true}}},
		"State":           map[string]bool{"Running": running},
		"NetworkSettings": map[string]any{"Ports": map[string]any{"2000/tcp": []map[string]string{{"HostIp": "127.0.0.1", "HostPort": port}}}},
	}))
}

func cloudflaredCreateFixture(t *testing.T, file, name string) exchange {
	t.Helper()
	create := mutate("POST", "/containers/create", `{"Id":"connector-container"}`)
	create.check = func(req *http.Request) {
		var input struct {
			container.Config
			HostConfig container.HostConfig
		}
		if err := json.NewDecoder(req.Body).Decode(&input); err != nil {
			t.Fatal(err)
		}
		host := input.HostConfig
		if req.URL.Query().Get("name") != name || !host.ReadonlyRootfs || host.Privileged ||
			host.NetworkMode != "edge-network-id" || input.User != connectorUser || host.LogConfig.Type != "none" ||
			len(host.Mounts) != 1 || !host.Mounts[0].ReadOnly || host.Mounts[0].Source != file ||
			len(host.PortBindings[cloudflaredPort()]) != 1 || host.PortBindings[cloudflaredPort()][0].HostIP != loopbackIP() ||
			strings.Contains(strings.Join(append(input.Cmd, input.Env...), " "), "synthetic-connector-token") {
			t.Fatal("cloudflared 컨테이너의 실행 범위나 토큰 전달 설정이 다름")
		}
		if err := compareConnectorToken(file, []byte("synthetic-connector-token")); err != nil {
			t.Fatal(err)
		}
	}
	return create
}

func TestCloudflaredRejectsRootfulDocker(t *testing.T) {
	fixture := fakeExecutor(t, get("/info", `{"SecurityOptions":["name=seccomp,profile=builtin"]}`))
	adapter := &Cloudflared{engine: fixture.engine}
	if err := adapter.Check(t.Context()); !errors.Is(err, errcode.TUN001) {
		t.Fatalf("일반 Docker 소켓이 거부되지 않음: %v", err)
	}
}

func TestCloudflaredRecreatesPrivateTokenDirectory(t *testing.T) {
	parent := connectorTmpfsDirectory(t)
	path := filepath.Join(parent, "connector-tokens")
	for range 2 {
		if err := ensureConnectorDirectory(path); err != nil {
			t.Fatal(err)
		}
		if err := checkConnectorDirectory(path); err != nil {
			t.Fatalf("재생성된 토큰 디렉터리가 보안 제약을 충족하지 않음: %v", err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(parent, path); err != nil {
		t.Fatal(err)
	}
	if err := ensureConnectorDirectory(path); !errors.Is(err, errcode.REQ006) {
		t.Fatalf("토큰 디렉터리 심볼릭 링크가 거부되지 않음: %v", err)
	}
}

func connectorTmpfsDirectory(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("/dev/shm", "cn-connector-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}
