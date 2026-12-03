package buildkit

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	buildArgName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	buildTarget  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

func (r Request) frontendOptions(contextDir string) ([]string, error) {
	name := r.Dockerfile
	if name == "" {
		name = "Dockerfile"
	}
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || len(name) > 512 ||
		strings.ContainsFunc(name, unicode.IsControl) || len(r.Arguments) > 64 {
		return nil, ErrInput
	}
	root, err := os.OpenRoot(contextDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	file, err := root.Lstat(name)
	if err != nil || !file.Mode().IsRegular() {
		return nil, ErrInput
	}
	var options []string
	if name != "Dockerfile" {
		options = append(options, "--opt=filename="+name)
	}
	switch r.Platform {
	case "linux/amd64", "linux/arm64":
		options = append(options, "--opt=platform="+r.Platform)
	case "":
	default:
		return nil, ErrInput
	}
	if r.Target != "" {
		if !buildTarget.MatchString(r.Target) {
			return nil, ErrInput
		}
		options = append(options, "--opt=target="+r.Target)
	}
	for _, key := range slices.Sorted(maps.Keys(r.Arguments)) {
		value := r.Arguments[key]
		if !buildArgName.MatchString(key) || len(value) > 2048 || strings.ContainsRune(value, 0) {
			return nil, ErrInput
		}
		options = append(options, "--opt=build-arg:"+key+"="+value)
	}
	return options, nil
}
