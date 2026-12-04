package backup

import (
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/platform/validate"
)

func privateDirectory(dir string) bool {
	return checkPrivateDirectory(dir) == nil
}

func checkPrivateDirectory(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return os.ErrInvalid
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 || !validate.OwnedByRootOrUser(info) {
		return os.ErrInvalid
	}
	return nil
}
