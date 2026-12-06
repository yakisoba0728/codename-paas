package buildkit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	NetworkImage        = "docker.io/library/docker:29.10.1-dind@sha256:788c403e819858c41171119a6fa32ac79431d3ea5b50596a9712a5a7db5a1679"
	filterCheckInterval = 30 * time.Second
)

var blockedIPv4 = strings.Fields(`
	0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16
	168.63.129.16/32 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24
	192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3
`)

type EgressConfig struct {
	// Protected must include all management, control plane and node receiver
	// addresses, including public addresses and any public frontend aliases.
	Protected []netip.Prefix `json:"protected"`
	DNS       netip.Addr     `json:"dns"`
	// PrivateRegistries are operator-approved, fixed IPv4 TLS endpoints.
	PrivateRegistries []netip.AddrPort `json:"privateRegistries"`
}

func (config EgressConfig) rules() (string, error) {
	if len(config.Protected) == 0 || len(config.Protected) > 256 || len(config.PrivateRegistries) > 32 ||
		!publicResolver(config.DNS) {
		return "", ErrInput
	}
	var rules strings.Builder
	rules.WriteString("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n")
	rules.WriteString("-A INPUT -i lo -j ACCEPT\n-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n")
	// Docker translates its embedded DNS port before the filter hook.
	rules.WriteString("-A OUTPUT -o lo -d 127.0.0.11/32 -j ACCEPT\n")
	rules.WriteString("-A OUTPUT -o lo -s 127.0.0.11/32 -m conntrack --ctstate ESTABLISHED -j ACCEPT\n")
	for _, prefix := range config.Protected {
		if !prefix.Addr().Is4() || prefix != prefix.Masked() || prefix.Contains(config.DNS) {
			return "", ErrInput
		}
	}
	for _, registry := range config.PrivateRegistries {
		if !registry.Addr().Is4() || !registry.Addr().IsPrivate() || registry.Port() == 0 {
			return "", ErrInput
		}
	}
	rules.WriteString(config.destinationRules("OUTPUT", "ACCEPT"))
	rules.WriteString("-A OUTPUT -m addrtype --dst-type UNICAST -j ACCEPT\nCOMMIT\n")
	return rules.String(), nil
}

func (config EgressConfig) destinationRules(chain, registryVerdict string) string {
	var rules strings.Builder
	for _, prefix := range config.Protected {
		rules.WriteString("-A " + chain + " -d " + prefix.String() + " -j REJECT\n")
	}
	for _, registry := range config.PrivateRegistries {
		rules.WriteString("-A " + chain + " -d " + registry.Addr().String() + "/32 -p tcp --dport " +
			strconv.Itoa(int(registry.Port())) + " -j " + registryVerdict + "\n")
	}
	for _, prefix := range blockedIPv4 {
		rules.WriteString("-A " + chain + " -d " + prefix + " -j REJECT\n")
	}
	return rules.String()
}

func publicResolver(address netip.Addr) bool {
	return address.Is4() && !slices.ContainsFunc(blockedIPv4, func(block string) bool {
		return netip.MustParsePrefix(block).Contains(address)
	})
}

type networkFilters struct{ anchor, host string }

func (session *buildSession) startNetwork(ctx context.Context) (networkFilters, error) {
	name := session.name + "-net"
	if _, err := session.command(ctx, nil, "network", "create", "--driver=bridge", "--ipv6=false",
		"--opt=com.docker.network.bridge.enable_icc=false", "--opt=com.docker.network.bridge.name="+session.bridge(), "--label", "codename.build="+session.name, name); err != nil {
		return networkFilters{}, err
	}
	session.networkCreated = true
	if _, err := session.docker(ctx, nil, "run", "--detach", "--name", name, "--label", "codename.build="+session.name,
		"--pull=never", "--network="+name, "--dns="+session.builder.dns, "--dns-search=.",
		"--sysctl=net.ipv6.conf.all.disable_ipv6=1", "--cap-drop=ALL", "--cap-add=NET_ADMIN",
		"--read-only", "--log-driver=none", "--memory=64m", "--pids-limit=32",
		"--entrypoint=/bin/sleep", NetworkImage, "infinity"); err != nil {
		return networkFilters{}, err
	}
	if _, err := session.docker(ctx, []byte(session.builder.filter), "exec", "-i", name, "/usr/sbin/iptables-restore"); err != nil {
		return networkFilters{}, err
	}
	anchor := restorePolicies(session.builder.filter)
	session.hostFilterAttempted = true
	started := time.Now()
	if err := session.installHostFilter(ctx); err != nil {
		return networkFilters{}, sessionError(fmt.Sprintf("install host network policy after %s",
			time.Since(started).Round(time.Millisecond)), err)
	}
	filters := networkFilters{anchor: anchor, host: session.hostFilterRules()}
	return filters, session.checkFilter(ctx, filters)
}

func (session buildSession) readFilter(ctx context.Context) (string, error) {
	rules, err := session.docker(ctx, nil, "exec", session.name+"-net", "/usr/sbin/iptables", "-S")
	if err == nil && !strings.Contains(rules, "-P OUTPUT DROP\n") {
		err = ErrBuild
	}
	return rules, err
}

func (session buildSession) checkFilter(ctx context.Context, expected networkFilters) error {
	anchor, err := session.readFilter(ctx)
	if err != nil || !sameFilterRules(expected.anchor, anchor) {
		return sessionError("anchor network policy", errors.Join(ErrBuild, err))
	}
	started := time.Now()
	host, err := session.readHostFilter(ctx)
	if err != nil {
		return sessionError(fmt.Sprintf("read host network policy after %s", time.Since(started).Round(time.Millisecond)), err)
	}
	if !sameFilterRules(expected.host, host) {
		return sessionError("host network policy readback differs from expected rules", ErrBuild)
	}
	return nil
}

func (session buildSession) removeNetwork(ctx context.Context) error {
	name := session.name + "-net"
	if err := session.removeNamed(ctx, name); err != nil {
		return err
	}
	id, err := session.command(ctx, nil, "network", "ls", "--no-trunc", "--filter", "name=^"+name+"$",
		"--filter", "label=codename.build="+session.name, "--format={{.ID}}")
	switch {
	case err != nil:
		return errors.Join(ErrCleanup, err)
	case id == "":
		return nil
	case !containerID.MatchString(id):
		return ErrCleanup
	}
	_, err = session.command(ctx, nil, "network", "rm", id)
	if err != nil {
		return errors.Join(ErrCleanup, err)
	}
	return nil
}

func (session buildSession) export(ctx context.Context, expected networkFilters, args []string) (err error) {
	defer func() {
		if errors.Is(err, context.DeadlineExceeded) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = errors.Join(buildLimit("time"), err)
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	var processes sync.WaitGroup
	defer func() {
		cancel()
		processes.Wait()
	}()
	done := make(chan error, 1)
	processes.Go(func() {
		_, err := session.docker(ctx, nil, args...)
		done <- err
	})
	// An anchor stop or daemon disconnect invalidates the namespace check.
	stopped := make(chan error, 1)
	processes.Go(func() {
		_, err := session.docker(ctx, nil, "wait", session.name+"-net")
		stopped <- err
	})
	ticker := time.NewTicker(filterCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case err := <-done:
			return session.finishExport(ctx, expected, err)
		case err := <-stopped:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.Join(ErrIsolationHeld, sessionError("network stopped", err))
		case <-session.builder.isolation.reload:
		case <-ticker.C:
		}
		if err := session.checkRunningIsolation(ctx, expected); err != nil {
			cancel()
			return errors.Join(err, <-done)
		}
	}
}

func (session buildSession) finishExport(ctx context.Context, expected networkFilters, exportErr error) error {
	// A lost filter can break the network before the periodic check runs.
	if err := session.checkRunningIsolation(ctx, expected); err != nil {
		return err
	}
	if exportErr != nil {
		return session.exportFailure(ctx, exportErr)
	}
	return nil
}

func (session buildSession) checkRunningIsolation(ctx context.Context, expected networkFilters) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if session.builder.isolation.missingEvents.Load() {
		return ErrIsolationHeld
	}
	check, stop := context.WithTimeout(ctx, commandTimeout)
	defer stop()
	if err := session.checkFilter(check, expected); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.Join(ErrIsolationHeld, err)
	}
	return nil
}
