package backup

import (
	"os"
	"path/filepath"

	"github.com/codename-dev/codename/internal/platform/validate"
)

func privateDirectory(dir string) bool {
	info, err := os.Lstat(dir)
	return err == nil && filepath.IsAbs(dir) && filepath.Clean(dir) == dir && info.IsDir() &&
		info.Mode().Perm() == 0o700 && validate.OwnedByRootOrUser(info)
}
