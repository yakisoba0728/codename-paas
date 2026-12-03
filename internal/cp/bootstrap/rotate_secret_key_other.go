//go:build !linux

package bootstrap

import "github.com/codename-dev/codename/internal/transport/cpipc"

func (SecretKeyFiles) WithLock(func() error) error            { return cpipc.ErrConfig }
func (SecretKeyFiles) workerKeyReader() cpipc.SecretKeyReader { return nil }
func publishSecretKeyFile(string, int, []byte, int64) error   { return cpipc.ErrConfig }
