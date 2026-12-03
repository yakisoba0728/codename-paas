//go:build !unix

package validate

import "os"

func OwnedByRootOrUser(os.FileInfo) bool { return false }

func OwnedByUser(os.FileInfo) bool { return false }

func OwnedByRoot(os.FileInfo) bool { return false }
