package agent

import (
	"bufio"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const builderUnit = "../../../deploy/systemd/codename-builder.service"

// builderService returns the [Service] settings of the builder unit, each key with its values in order.
func builderService(t *testing.T) map[string][]string {
	t.Helper()
	const unit = builderUnit
	data, err := os.ReadFile(builderUnit)
	if err != nil {
		t.Fatal(err)
	}
	settings := make(map[string][]string)
	section := ""
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";"):
		case strings.HasPrefix(line, "["):
			section = line
		case section == "[Service]":
			key, value, ok := strings.Cut(line, "=")
			if !ok {
				t.Fatalf("%s: malformed line %q", unit, line)
			}
			settings[key] = append(settings[key], value)
		}
	}
	return settings
}

// The host Docker engine bind-mounts each checkout as the build context and resolves
// the path in the host mount namespace. With PrivateTmp=yes a checkout under the
// service's /tmp or /var/tmp names a path that the engine cannot see, so every build
// of a documented installation would fail to start.
func TestBuilderUnitKeepsCheckoutsVisibleToDocker(t *testing.T) {
	settings := builderService(t)
	if slices.Contains(settings["PrivateTmp"], "yes") {
		requireStateTMPDIR(t, builderUnit, settings)
	}
}

// requireStateTMPDIR requires TMPDIR in a 0700 directory that systemd creates under the state directory.
func requireStateTMPDIR(t *testing.T, unit string, settings map[string][]string) {
	t.Helper()
	var tmpdir string
	for _, environment := range settings["Environment"] {
		for _, assignment := range strings.Fields(environment) {
			if value, ok := strings.CutPrefix(assignment, "TMPDIR="); ok {
				tmpdir = value
			}
		}
	}
	state, ok := strings.CutPrefix(tmpdir, "%S/")
	if !ok || path.Clean(state) != state || !filepath.IsLocal(state) {
		t.Fatalf("%s: PrivateTmp=yes hides /tmp from the host Docker engine, but TMPDIR=%q is not under the state directory", unit, tmpdir)
	}
	if !slices.Contains(strings.Fields(strings.Join(settings["StateDirectory"], " ")), state) ||
		!slices.Equal(settings["StateDirectoryMode"], []string{"0700"}) {
		t.Fatalf("%s: systemd does not create TMPDIR %q as a 0700 state directory: %v %v", unit, tmpdir,
			settings["StateDirectory"], settings["StateDirectoryMode"])
	}
}
