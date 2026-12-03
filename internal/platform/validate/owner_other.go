//go:build !unix

package validate

import "os"

const regularReadFlags = os.O_RDONLY

func OwnedByRootOrUser(os.FileInfo) bool { return false }

func OwnedByUser(os.FileInfo) bool { return false }

func OwnedByRoot(os.FileInfo) bool { return false }
