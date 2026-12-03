//go:build !unix

package bootstrap

import "os"

func openSecretKeyFile(*os.Root, string) (*os.File, error) {
	return nil, errAPIConfiguration
}
