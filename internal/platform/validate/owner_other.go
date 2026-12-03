//go:build !unix

package validate

import "os"

func OwnedByRootOrUser(os.FileInfo) bool { return false }

func OwnedByUser(os.FileInfo) bool { return false }

func OwnedByUID(os.FileInfo, int) bool { return false }
