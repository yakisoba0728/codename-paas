//go:build !unix

package bootstrap

import "os"

const readFlags = os.O_RDONLY

func owned(os.FileInfo) bool { return false }

func trustedCA(os.FileInfo) bool { return false }
