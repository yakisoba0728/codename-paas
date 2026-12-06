package buildkit

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const firewallHelperLabel = "codename.build.firewall-helper"

func (session buildSession) bridge() string {
	return session.builder.bridgePrefix() + strings.TrimPrefix(session.name, session.builder.prefix)[:7]
}

func (session buildSession) hostFilterRules() string {
	bridge := session.bridge()
	return "-N " + bridge + "\n" + session.builder.egress.destinationRules(bridge, "RETURN")
}

func (session buildSession) installHostFilter(ctx context.Context) error {
	bridge := session.bridge()
	rules := "*filter\n:" + bridge + " - [0:0]\n" +
		"-I INPUT 1 -i " + bridge + " -j REJECT\n" +
		"-I FORWARD 1 -i " + bridge + " -j " + bridge + "\n" +
		"-I DOCKER-USER 1 -i " + bridge + " -j " + bridge + "\n" +
		session.builder.egress.destinationRules(bridge, "RETURN") + "COMMIT\n"
	_, err := session.hostFirewall(ctx, []byte(rules), "/usr/sbin/iptables-restore", "--wait", "--noflush")
	return err
}

func (session buildSession) readHostFilter(ctx context.Context) (string, error) {
	const script = `
iptables -w -S INPUT
iptables -w -S FORWARD
iptables -w -S DOCKER-USER
iptables -w -S "$1"
`
	bridge := session.bridge()
	rules, err := session.hostFirewall(ctx, []byte(script), "/bin/sh", "-es", "--", bridge)
	if err != nil {
		return "", err
	}
	return scopedHostRules(rules, bridge)
}

func scopedHostRules(rules, bridge string) (string, error) {
	wanted := map[string]string{
		"INPUT":       "-A INPUT -i " + bridge + " -j REJECT",
		"FORWARD":     "-A FORWARD -i " + bridge + " -j " + bridge,
		"DOCKER-USER": "-A DOCKER-USER -i " + bridge + " -j " + bridge,
	}
	found := make(map[string]bool, len(wanted))
	var policy strings.Builder
	for line := range strings.SplitSeq(rules, "\n") {
		line = strings.TrimSuffix(line, " --reject-with icmp-port-unreachable")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		chain := fields[1]
		if chain == bridge {
			policy.WriteString(line)
			policy.WriteByte('\n')
		}
		if fields[0] != "-A" || wanted[chain] == "" || found[chain] {
			continue
		}
		if line == wanted[chain] {
			found[chain] = true
		} else if !otherBuilderRule(fields, bridge) {
			return "", fmt.Errorf("%w: unexpected rule ahead of the %s hook", ErrBuild, chain)
		}
	}
	if len(found) != len(wanted) || policy.Len() == 0 {
		return "", fmt.Errorf("%w: missing a host hook or the builder chain", ErrBuild)
	}
	return policy.String(), nil
}

func otherBuilderRule(fields []string, bridge string) bool {
	if len(fields) != 6 || fields[2] != "-i" || fields[4] != "-j" || fields[3] == bridge ||
		len(fields[3]) != 15 || !strings.HasPrefix(fields[3], "cb") {
		return false
	}
	return (fields[1] == "INPUT" && fields[5] == "REJECT") ||
		((fields[1] == "FORWARD" || fields[1] == "DOCKER-USER") && fields[5] == fields[3])
}

func (session buildSession) removeHostFilter(ctx context.Context) error {
	return session.removeHostChain(ctx, session.bridge())
}

func (session buildSession) removeHostChain(ctx context.Context, bridge string) error {
	const script = `
if iptables -w -C INPUT -i "$1" -j REJECT 2>/dev/null; then
	iptables -w -D INPUT -i "$1" -j REJECT
fi
if iptables -w -C FORWARD -i "$1" -j "$1" 2>/dev/null; then
	iptables -w -D FORWARD -i "$1" -j "$1"
fi
if iptables -w -C DOCKER-USER -i "$1" -j "$1" 2>/dev/null; then
	iptables -w -D DOCKER-USER -i "$1" -j "$1"
fi
if iptables -w -S "$1" >/dev/null 2>&1; then
	iptables -w -F "$1"
	iptables -w -X "$1"
fi
`
	_, err := session.hostFirewall(ctx, []byte(script), "/bin/sh", "-es", "--", bridge)
	if err != nil {
		return errors.Join(ErrCleanup, err)
	}
	return nil
}

// The helper runs in the Docker host namespace. The build receives neither
// the daemon socket nor the helper's network capabilities.
func (session buildSession) hostFirewall(ctx context.Context, input []byte, executable string, args ...string) (string, error) {
	return session.docker(ctx, input, append([]string{"run", "--rm", "-i", "--pull=never",
		"--network=host", "--cap-drop=ALL", "--cap-add=NET_ADMIN", "--security-opt=no-new-privileges",
		"--read-only", "--pids-limit=16", "--label", "codename.build=" + session.name, "--label", firewallHelperLabel + "=true",
		"--entrypoint=" + executable, NetworkImage}, args...)...)
}
