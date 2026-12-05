package agent

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
)

const checkoutPattern = "cn-agent-build-"

// checkoutName matches the checkouts of one builder instance. os.MkdirTemp
// appends decimal digits, and a resource prefix ends in a hyphen, so the
// checkouts of an instance whose prefix extends this one do not match.
func checkoutName(prefix string) (*regexp.Regexp, error) {
	if prefix == "" || !strings.HasSuffix(prefix, "-") {
		return nil, buildkit.ErrInput
	}
	return regexp.Compile("^" + regexp.QuoteMeta(checkoutPattern+prefix) + "[0-9]+$")
}

// SweepCheckouts removes the source checkouts of the builder instance with the
// given resource prefix that an earlier process left behind when it stopped
// without its deferred cleanup, for example after a power cut. Startup recovery
// already owns every Docker resource with this prefix on the host, so the call
// must precede the first build of the process. Symbolic links and other entries
// that are not directories are left alone.
func SweepCheckouts(prefix string) (int, error) {
	name, err := checkoutName(prefix)
	if err != nil {
		return 0, err
	}
	dir := os.TempDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	removed := 0
	var failure error
	for _, entry := range entries {
		if !entry.IsDir() || !name.MatchString(entry.Name()) {
			continue
		}
		// RemoveAll does not follow a link that replaces the entry or a link inside it.
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			failure = errors.Join(failure, err)
			continue
		}
		removed++
	}
	return removed, failure
}
