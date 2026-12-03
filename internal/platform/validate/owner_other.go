//go:build !unix

package validate

import "os"

func OwnedByRootOrUser(os.FileInfo) bool { return false }
