//go:build !unix

package validate

import "os"

const regularReadFlags = os.O_RDONLY

func OwnedByRootOrUser(os.FileInfo) bool { return false }
