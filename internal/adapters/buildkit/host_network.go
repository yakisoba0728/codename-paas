package buildkit

import (
	"context"
	"errors"
	"strings"
)

func (session buildSession) bridge() string {
	return "cb" + strings.TrimPrefix(session.name, session.builder.prefix)[:13]
}

func (session buildSession) installHostFilter(ctx context.Context) (string, error) {
	bridge := session.bridge()
	rules := "*filter\n:" + bridge + " - [0:0]\n" +
		"-I INPUT 1 -i " + bridge + " -j REJECT\n" +
		"-I DOCKER-USER 1 -i " + bridge + " -j " + bridge + "\n" +
		session.builder.egress.destinationRules(bridge, "RETURN") + "COMMIT\n"
	_, err := session.hostFirewall(ctx, []byte(rules), "/usr/sbin/iptables-restore", "--wait", "--noflush")
	if err != nil {
		return "", err
	}
	return session.readHostFilter(ctx)
}

func (session buildSession) readHostFilter(ctx context.Context) (string, error) {
	const script = `
iptables -w -C INPUT -i "$1" -j REJECT
iptables -w -C FORWARD -j DOCKER-USER
iptables -w -C DOCKER-USER -i "$1" -j "$1"
iptables -w -S "$1"
`
	return session.hostFirewall(ctx, []byte(script), "/bin/sh", "-es", "--", session.bridge())
}

func (session buildSession) removeHostFilter(ctx context.Context) error {
	const script = `
if iptables -w -C INPUT -i "$1" -j REJECT 2>/dev/null; then
	iptables -w -D INPUT -i "$1" -j REJECT
fi
if iptables -w -C DOCKER-USER -i "$1" -j "$1" 2>/dev/null; then
	iptables -w -D DOCKER-USER -i "$1" -j "$1"
fi
if iptables -w -S "$1" >/dev/null 2>&1; then
	iptables -w -F "$1"
	iptables -w -X "$1"
fi
`
	_, err := session.hostFirewall(ctx, []byte(script), "/bin/sh", "-es", "--", session.bridge())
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
		"--read-only", "--pids-limit=16", "--label", "codename.build=" + session.name,
		"--entrypoint=" + executable, NetworkImage}, args...)...)
}
