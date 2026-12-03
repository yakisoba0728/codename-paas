package validate

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	branchSegment      = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	registryRepository = regexp.MustCompile(`^[a-z0-9]+(?:(?:[.]|_{1,2}|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[.]|_{1,2}|-+)[a-z0-9]+)*)*$`)
)

// GitBranch validates a branch name shared by approval planning and source access.
func GitBranch(branch string) bool {
	if len(branch) > 255 || branch == "@" || strings.Contains(branch, "..") || strings.HasSuffix(branch, ".") {
		return false
	}
	for _, segment := range strings.Split(branch, "/") {
		if !branchSegment.MatchString(segment) || strings.HasPrefix(segment, ".") || strings.HasSuffix(segment, ".lock") {
			return false
		}
	}
	return true
}

// RegistryOrigin validates the HTTPS origin and repository before planning or access.
func RegistryOrigin(origin, name string) (*url.URL, bool) {
	base, err := url.Parse(origin)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.Path != "" ||
		base.User != nil || base.ForceQuery || base.RawQuery != "" || strings.Contains(origin, "#") ||
		len(base.Host)+1+len(name) > 255 || !registryRepository.MatchString(name) {
		return nil, false
	}
	return base, true
}
