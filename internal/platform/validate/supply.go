package validate

import (
	"errors"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

var (
	ErrRegistryReference = errors.New("invalid registry reference")
	branchSegment        = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	repository           = regexp.MustCompile(`^[a-z0-9]+(?:(?:[.]|_{1,2}|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[.]|_{1,2}|-+)[a-z0-9]+)*)*$`)
	imageTag             = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	imageDigest          = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ImageReference names the registry account an image belongs to and the digest it pins, in lowercase hex.
type ImageReference struct {
	Origin, Repository, Digest string
}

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

// GitSourceURL accepts the canonical HTTPS repository claim stored in an application spec.
func GitSourceURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawPath != "" || u.ForceQuery ||
		u.RawQuery != "" || strings.Contains(value, "#") || u.String() != value {
		return false
	}
	host, err := DNSName(u.Host)
	owner, repo, ok := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	return err == nil && host == u.Host && ok && gitRepositorySegment(owner) && gitRepositorySegment(repo) &&
		!strings.HasSuffix(strings.ToLower(repo), ".git")
}

func gitRepositorySegment(value string) bool {
	return len(value) <= 100 && branchSegment.MatchString(value) && value != "." && value != ".."
}

// SameGitBranch compares a branch name with its refs/heads spelling.
func SameGitBranch(left, right string) bool {
	return strings.TrimPrefix(left, "refs/heads/") == strings.TrimPrefix(right, "refs/heads/")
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

// RegistryImage splits host[:port]/repository[:tag][@sha256:hex]. It accepts only the spelling a registry
// account is compared with, so short names, aliases and anything that would need rewriting are refused.
func RegistryImage(image string) (ImageReference, error) {
	name, pin, pinned := strings.Cut(image, "@")
	host, path, found := strings.Cut(name, "/")
	path, tag, tagged := strings.Cut(path, ":")
	address, port, hasPort := strings.Cut(host, ":")
	digest, sha256 := strings.CutPrefix(pin, "sha256:")
	canonical, err := DNSName(address)
	number, portErr := Port(port)
	if !found || err != nil || canonical != address || hasPort == (portErr != nil) || number == 443 ||
		!hasPort && !strings.Contains(address, ".") || pinned && (!sha256 || !imageDigest.MatchString(digest)) ||
		tagged && !imageTag.MatchString(tag) || len(host)+1+len(path) > 255 || !repository.MatchString(path) {
		return ImageReference{}, ErrRegistryReference
	}
	return ImageReference{Origin: "https://" + host, Repository: path, Digest: digest}, nil
}

// GitTreePath reports whether a checkout path stays within the Git tree.
func GitTreePath(name string) bool {
	if len(name) > 1024 || path.Clean(name) != name || !filepath.IsLocal(name) ||
		strings.ContainsRune(name, '\\') || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "." || segment == ".." || strings.EqualFold(segment, ".git") {
			return false
		}
	}
	return true
}

// GitBuildContext accepts the repository root or a path inside the Git tree.
func GitBuildContext(value string) bool {
	return value == "" || value == "." || GitTreePath(value)
}
