//go:build !linux

package bootstrap

import (
	"errors"
	"net"
)

func Listen(string) (net.Listener, error) {
	return nil, errors.New("bootstrap socket peer credentials require Linux")
}
