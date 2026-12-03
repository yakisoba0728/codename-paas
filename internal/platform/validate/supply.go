package validate

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
)

var (
	ErrRegistryReference = errors.New("invalid registry reference")
	branchSegment        = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	repository           = regexp.MustCompile(`^[a-z0-9]+(?:(?:[.]|_{1,2}|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[.]|_{1,2}|-+)[a-z0-9]+)*)*$`)
)

// GitBranch reports whether branch is a supported Git branch name.
func GitBranch(branch string) bool {
	if len(branch) > 255 || branch == "@" || strings.HasPrefix(branch, "-") || strings.Contains(branch, "..") || strings.HasSuffix(branch, ".") {
		return false
	}
	for _, segment := range strings.Split(branch, "/") {
		if !branchSegment.MatchString(segment) || strings.HasPrefix(segment, ".") || strings.HasSuffix(segment, ".lock") {
			return false
		}
	}
	return true
}

// ApprovedGitBranch accepts a branch as stored by a source connection.
func ApprovedGitBranch(branch string) bool {
	const prefix = "refs/heads/"
	name := strings.TrimPrefix(branch, prefix)
	return len(name)+len(prefix) <= 255 && GitBranch(name)
}

// RegistryRepository validates the HTTPS origin and repository of a registry reference.
func RegistryRepository(origin, name string) (*url.URL, error) {
	base, err := url.Parse(origin)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.Path != "" ||
		base.User != nil || base.ForceQuery || base.RawQuery != "" || strings.Contains(origin, "#") ||
		len(base.Host)+1+len(name) > 255 || !repository.MatchString(name) {
		return nil, ErrRegistryReference
	}
	return base, nil
}
