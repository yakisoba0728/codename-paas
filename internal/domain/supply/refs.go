package supply

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	branchSegment = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	repository    = regexp.MustCompile(`^[a-z0-9]+(?:(?:[.]|_{1,2}|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[.]|_{1,2}|-+)[a-z0-9]+)*)*$`)
)

func ValidBranch(branch string) bool {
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

// ValidApprovedBranch accepts a branch as stored by the source connection API.
func ValidApprovedBranch(branch string) bool {
	const prefix = "refs/heads/"
	name := strings.TrimPrefix(branch, prefix)
	return len(name)+len(prefix) <= 255 && ValidBranch(name)
}

// RegistryRepository validates a registry binding and returns its pinned host/name prefix.
func RegistryRepository(origin, name string) (string, bool) {
	base, err := url.Parse(origin)
	if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.Path != "" ||
		base.User != nil || base.ForceQuery || base.RawQuery != "" || strings.Contains(origin, "#") ||
		len(base.Host)+1+len(name) > 255 || !repository.MatchString(name) {
		return "", false
	}
	return base.Host + "/" + name, true
}
