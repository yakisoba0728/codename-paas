//go:build !unix

package config

import "os"

const readFlags = os.O_RDONLY
