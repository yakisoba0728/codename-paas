//go:build !unix

package validate

import "os"

const regularReadFlags = os.O_RDONLY

func OwnedByRootOrUser(os.FileInfo) bool { return false }

func SingleLink(os.FileInfo) bool { return false }

func OwnedByUser(os.FileInfo) bool { return false }

func OwnedByUID(os.FileInfo, int) bool { return false }

func OwnerIs(os.FileInfo, uint32) bool { return false }

func OwnedByRoot(os.FileInfo) bool { return false }

// IsPathShapeError reports invalid directory traversal or symlink resolution.
func IsPathShapeError(error) bool { return false }
