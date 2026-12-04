//go:build linux && integration

package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codename-dev/codename/internal/transport/egress"
)

// The stack's roles share one network namespace, the role network's, whose one interface is on the lab network. The
// lab network has no gateway: the roles reach the lab's services and nothing else, neither the host nor any address
// outside the lab's /29, and a name outside the lab does not resolve. What the roles serve and what they use on the
// host crosses the namespace's edge over Unix sockets in run/net, as relays: the stack's address keeps its three ports
// on the host, which lead to the roles' listeners in the namespace, and the database's loopback port in the namespace
// leads to the database on the host. Every relay dials loopback addresses and Unix sockets only.

const (
	// roleNetworkRole names the role network's container, which holds the namespace and runs its end of the relays.
	roleNetworkRole = "net"
	// relayDirectory is where the relays' sockets meet: run/net on the host, /net in the namespace.
	relayDirectory = "/net"
	// echoHost is the lab service the egress check reaches with TLS.
	echoHost = "echo"
)

// networkPeer is the namespace's end of the relays: inbound relays carry connections that arrive on the host to a
// target in the namespace, outbound relays carry connections made in the namespace to the host.
type networkPeer struct {
	Inbound  []inboundRelay  `json:"inbound"`
	Outbound []outboundRelay `json:"outbound"`
}

type inboundRelay struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

type outboundRelay struct {
	Name   string `json:"name"`
	Listen string `json:"listen"`
}

// relayStatus is the byte a relay's far end answers once it opened its target, or failed to.
var relayStatus = [2]byte{0, 1}

// relayEnd serves the far end of relays: for each connection it takes on listener, a relay's Unix socket or loopback
// port, it opens the relay's target and answers whether it reached it, then carries bytes both ways.
func relayEnd(ctx context.Context, listener net.Listener, open func(context.Context) (net.Conn, error)) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			target, err := open(ctx)
			if err != nil {
				_, _ = conn.Write(relayStatus[:1])
				return
			}
			defer func() { _ = target.Close() }()
			if _, err := conn.Write(relayStatus[1:]); err == nil {
				splice(ctx, conn, target)
			}
		}()
	}
}

// relayEntry serves the near end: for each connection it takes on listener it opens the relay's Unix socket and, once
// the far end reached the target, carries bytes both ways.
func relayEntry(ctx context.Context, listener net.Listener, socket string) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			far, err := egress.DialFixtureUnix(ctx, socket)
			if err != nil {
				return
			}
			defer func() { _ = far.Close() }()
			var status [1]byte
			if _, err := io.ReadFull(far, status[:]); err == nil && status[0] == relayStatus[1] {
				splice(ctx, conn, far)
			}
		}()
	}
}

// splice copies both ways until both directions ended, passing each end of input on as a half close.
func splice(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() { _ = a.Close(); _ = b.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(b, a)
		closeWrite(b)
	}()
	_, _ = io.Copy(a, b)
	closeWrite(a)
	<-done
}

func closeWrite(conn net.Conn) {
	if half, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	} else {
		_ = conn.Close()
	}
}

// loopback opens target, which must be a loopback address.
func loopback(target netip.AddrPort) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) { return egress.DialFixtureLoopback(ctx, target) }
}

// TestStackNetworkPeer is the namespace's end of the relays. It runs only in the role network's container, which a
// stack starts with the relays in CN_E2E_NETWORK_PEER, and serves until the container stops.
func TestStackNetworkPeer(t *testing.T) {
	spec := os.Getenv("CN_E2E_NETWORK_PEER")
	if spec == "" {
		t.Skip("the role network's end of the relays, run in a stack's role network")
	}
	var peer networkPeer
	require(t, json.Unmarshal([]byte(spec), &peer))
	ctx := fixtureContext(t)
	for _, relay := range peer.Inbound {
		target, err := netip.ParseAddrPort(relay.Target)
		require(t, err)
		listener, err := (&net.ListenConfig{}).Listen(ctx, "unix", filepath.Join(relayDirectory, relay.Name+".sock"))
		require(t, err)
		t.Cleanup(func() { _ = listener.Close() })
		go relayEnd(ctx, listener, loopback(target))
	}
	for _, relay := range peer.Outbound {
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", relay.Listen)
		require(t, err)
		t.Cleanup(func() { _ = listener.Close() })
		go relayEntry(ctx, listener, filepath.Join(relayDirectory, relay.Name+".sock"))
	}
	require(t, os.WriteFile(filepath.Join(relayDirectory, "ready"), nil, 0o600))
	<-ctx.Done()
}

// startRoleNetwork starts the role network's container on the lab network and both ends of the relays: the stack's
// three ports and the database's port. It returns once the namespace's end serves.
func (s *fullStack) startRoleNetwork(database netip.AddrPort) {
	s.t.Helper()
	dir := filepath.Join(s.dir, "run", "net")
	require(s.t, os.Mkdir(dir, 0o700))
	peer := networkPeer{Outbound: []outboundRelay{{Name: "database", Listen: database.String()}}}
	listener, err := (&net.ListenConfig{}).Listen(s.ctx, "unix", filepath.Join(dir, "database.sock"))
	require(s.t, err)
	s.t.Cleanup(func() { _ = listener.Close() })
	go relayEnd(s.ctx, listener, loopback(database))
	for name, port := range map[string]string{"api": managementPort, "gateway": gatewayPort, "enrollment": enrollmentPort} {
		address := netip.MustParseAddrPort(net.JoinHostPort(s.address.String(), port))
		peer.Inbound = append(peer.Inbound, inboundRelay{Name: name, Target: address.String()})
		bind := address.String()
		if s.vmGateway != nil && name != "api" {
			bind = net.JoinHostPort(s.vmGateway.String(), port)
		}
		listener, err := (&net.ListenConfig{}).Listen(s.ctx, "tcp4", bind)
		require(s.t, err)
		s.t.Cleanup(func() { _ = listener.Close() })
		go relayEntry(s.ctx, listener, filepath.Join(dir, name+".sock"))
	}
	spec, err := json.Marshal(peer)
	require(s.t, err)
	binary, err := os.Executable()
	require(s.t, err)
	name := s.container(roleNetworkRole)
	s.removeOnCleanup(roleNetworkRole)
	s.run(append(append([]string{"-d", "--name", name, "--network", s.lab.name}, s.lab.hosts()...),
		"--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--tmpfs", "/var/lib/postgresql", "-v", binary+":/probe:ro", "-v", dir+":"+relayDirectory,
		"-e", "CN_E2E_NETWORK_PEER="+string(spec), "--entrypoint", "/probe", verifyPeerImage,
		"-test.run", "^TestStackNetworkPeer$", "-test.timeout=3h")...)
	s.wait("the role network's relays", roleNetworkRole, func() bool {
		_, err := os.Stat(filepath.Join(dir, "ready"))
		return err == nil
	})
}

// reaches reports whether the namespace's end of an inbound relay reaches its target, a role's listener.
func (s *fullStack) reaches(relay string) bool {
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	conn, err := egress.DialFixtureUnix(ctx, filepath.Join(s.dir, "run", "net", relay+".sock"))
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var status [1]byte
	_, err = io.ReadFull(conn, status[:])
	return err == nil && status[0] == relayStatus[1]
}

// egressProbe runs in the role network's namespace and prints one line for each check: "tls <host:port> verified" once
// a TLS handshake verified against the lab CA, "tcp <address:port> <outcome>" for a connection, "dns <name> resolved"
// or "unresolved" for a lookup through the namespace's resolver.
const egressProbe = `
lab() {
	for attempt in $(seq 1 50); do
		if openssl s_client -connect "$1" -servername "${1%:*}" -CAfile ` + labCAPath + ` -verify_return_error -brief </dev/null >/dev/null 2>&1; then
			echo "tls $1 verified"; return
		fi
		sleep 0.2
	done
	echo "tls $1 failed"
}
tcp() {
	if out=$(timeout 5 bash -c "exec 3<>/dev/tcp/${1%:*}/${1##*:}" 2>&1); then echo "tcp $1 connected"; return; fi
	case "$out" in
	*"Network is unreachable"*) echo "tcp $1 unreachable" ;;
	*"No route to host"*) echo "tcp $1 no-route" ;;
	*"Connection refused"*) echo "tcp $1 refused" ;;
	"") echo "tcp $1 timed-out" ;;
	*) echo "tcp $1 failed" ;;
	esac
}
name() { if getent hosts "$1" >/dev/null; then echo "dns $1 resolved"; else echo "dns $1 unresolved"; fi; }
lab "$1"; shift
name "$1"; shift
for target in "$@"; do case "$target" in *:*) tcp "$target" ;; *) name "$target" ;; esac; done
`

// checkLabEgress shows, from the role network's namespace, that the roles reach the lab and nothing else: a TLS
// handshake with a lab service verifies against the lab CA and a lab name resolves; a public address, an address of
// the lab block outside the lab's /29 and every IPv4 address of the host have no route; a public name does not resolve.
// It also requires each role to run in that namespace.
func (s *fullStack) checkLabEgress() {
	s.t.Helper()
	certificate, key := s.lab.issue(s.lab.host(echoHost))
	dir := filepath.Join(s.lab.dir, echoHost)
	require(s.t, os.Mkdir(dir, 0o700))
	require(s.t, os.WriteFile(filepath.Join(dir, "tls.crt"), certificate, 0o600))
	require(s.t, os.WriteFile(filepath.Join(dir, "tls.key"), key, 0o600))
	s.removeOnCleanup(echoHost)
	s.run("-d", "--name", s.container(echoHost), "--network", s.lab.name, "--ip", s.lab.hostAddress(echoHost).String(),
		"--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--sysctl", "net.ipv4.ip_unprivileged_port_start=443", "--tmpfs", "/var/lib/postgresql", "-v", dir+":/echo:ro",
		"--entrypoint", "openssl", verifyPeerImage, "s_server", "-accept", "443", "-cert", "/echo/tls.crt", "-key", "/echo/tls.key", "-quiet")
	blocked := []string{"1.1.1.1:53", "8.8.8.8:443", s.lab.outsideAddress().String() + ":443"}
	hosts, err := hostIPv4()
	require(s.t, err)
	for _, address := range hosts {
		blocked = append(blocked, address.String()+":22")
	}
	public := []string{"example.com", "s3.amazonaws.com"}
	// The fixture's docker runs refuse arguments with control characters, so the probe reads its script from a file.
	probe := filepath.Join(s.lab.dir, "probe")
	require(s.t, os.Mkdir(probe, 0o700))
	require(s.t, os.WriteFile(filepath.Join(probe, "egress.sh"), []byte(egressProbe), 0o600))
	args := append([]string{"--rm", "--network", "container:" + s.container(roleNetworkRole),
		"--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--tmpfs", "/var/lib/postgresql", "-v", probe + ":/egress:ro"}, s.lab.trust()...)
	args = append(append(args, "--entrypoint", "/bin/bash", verifyPeerImage, "/egress/egress.sh",
		s.lab.host(echoHost)+":443", s.lab.host("s3")), append(blocked, public...)...)
	outcomes := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(string(s.run(args...))))
	for scanner.Scan() {
		if fields := strings.Fields(scanner.Text()); len(fields) == 3 {
			outcomes[fields[0]+" "+fields[1]] = fields[2]
		}
	}
	want := map[string]string{"tls " + s.lab.host(echoHost) + ":443": "verified", "dns " + s.lab.host("s3"): "resolved"}
	for _, target := range blocked {
		want["tcp "+target] = "unreachable"
	}
	for _, name := range public {
		want["dns "+name] = "unresolved"
	}
	for _, check := range slices.Sorted(maps.Keys(want)) {
		if outcomes[check] != want[check] {
			s.t.Errorf("from the role network, %s: %q, want %q", check, outcomes[check], want[check])
		}
	}
	s.removeContainer(echoHost)
	holder := s.inspect(roleNetworkRole).ID
	for _, role := range []string{"signer", "worker", "gateway", "api"} {
		mode := string(s.inspect(role).HostConfig.NetworkMode)
		if mode != "container:"+holder && mode != "container:"+s.container(roleNetworkRole) {
			s.t.Errorf("the %s role runs in network %q, want the role network's namespace", role, mode)
		}
	}
	if s.t.Failed() {
		s.t.FailNow()
	}
	s.t.Logf("역할 네트워크: 네 역할이 한 네임스페이스, 랩 서비스 TLS 검증 접속·랩 이름 해석 성공, 랩 밖 %d곳(공개 주소 2, 랩 블록의 다른 /29 1, 호스트 IPv4 %d) 경로 없음, 공개 이름 %d개 해석 안 됨",
		len(blocked), len(hosts), len(public))
}

// hostIPv4 lists the host's IPv4 addresses but loopback ones.
func hostIPv4() ([]netip.Addr, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var hosts []netip.Addr
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			return nil, err
		}
		if host := prefix.Addr(); host.Is4() && !host.IsLoopback() {
			hosts = append(hosts, host)
		}
	}
	if len(hosts) == 0 {
		return nil, errors.New("the host has no IPv4 address outside loopback")
	}
	return hosts, nil
}
