package buildkit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var sessionSuffix = regexp.MustCompile(`^[a-z2-7]{26}$`)
var bridgeSuffix = regexp.MustCompile(`^[a-z2-7]{7}$`)
var sessionStage = regexp.MustCompile(`^\.(build|isolation-check)-[0-9]+$`)

func (b *Builder) bridgePrefix() string {
	digest := sha256.Sum256([]byte(b.prefix))
	return "cb" + hex.EncodeToString(digest[:3])
}

// checkStage holds the Docker client configuration of one host-level check.
// Startup recovery removes a stage left by a crash.
func (b *Builder) checkStage() (string, error) {
	stage, err := os.MkdirTemp(b.artifactDir, ".isolation-check-")
	if err != nil {
		return "", err
	}
	if err := os.Mkdir(filepath.Join(stage, "docker-config"), 0o700); err != nil {
		return "", errors.Join(err, os.Remove(stage))
	}
	return stage, nil
}

func (b *Builder) cleanSessions(ctx context.Context) (failure error) {
	stage, err := b.checkStage()
	if err != nil {
		return err
	}
	defer func() { failure = errors.Join(failure, os.RemoveAll(stage)) }()
	session := buildSession{builder: b, stage: stage, name: b.prefix + strings.Repeat("a", 26)}
	bridges := make(map[string]bool)
	if err := session.removeSessions(ctx, "container", bridges); err != nil {
		return err
	}
	if err := session.removeSessions(ctx, "network", bridges); err != nil {
		return err
	}
	rules, err := session.hostFirewall(ctx, nil, "/usr/sbin/iptables", "-w", "-S")
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(rules, "\n") {
		chain, ok := strings.CutPrefix(line, "-N ")
		if suffix, matches := strings.CutPrefix(chain, b.bridgePrefix()); ok && matches && bridgeSuffix.MatchString(suffix) {
			bridges[chain] = true
		}
	}
	for bridge := range bridges {
		if err := session.removeHostChain(ctx, bridge); err != nil {
			return err
		}
	}
	return b.removeStaleStages(filepath.Base(stage))
}

func (b *Builder) removeStaleStages(current string) error {
	root, err := os.OpenRoot(b.artifactDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	children, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, child := range children {
		if child.Name() == current || !child.IsDir() || !sessionStage.MatchString(child.Name()) {
			continue
		}
		if err := root.RemoveAll(child.Name()); err != nil {
			return err
		}
	}
	return nil
}

func (session buildSession) removeSessions(ctx context.Context, kind string, bridges map[string]bool) error {
	list := []string{kind, "ls", "--no-trunc", "--filter", "label=codename.build", `--format={{.ID}} {{.Label "codename.build"}}`}
	remove := []string{kind, "rm"}
	if kind == "container" {
		list = append(list, "--all")
		remove = append(remove, "--force", "--volumes")
	}
	rows, err := session.command(ctx, nil, list...)
	if err != nil {
		return err
	}
	for row := range strings.SplitSeq(rows, "\n") {
		id, label, ok := strings.Cut(row, " ")
		suffix, matches := strings.CutPrefix(label, session.builder.prefix)
		if !ok || !matches || !sessionSuffix.MatchString(suffix) {
			continue
		}
		if !containerID.MatchString(id) {
			return ErrCleanup
		}
		bridges[session.builder.bridgePrefix()+suffix[:7]] = true
		// Recover older installations whose label survived a crash before upgrade.
		bridges["cb"+suffix[:13]] = true
		if _, err := session.command(ctx, nil, append(remove, id)...); err != nil {
			return errors.Join(ErrCleanup, err)
		}
	}
	return nil
}
