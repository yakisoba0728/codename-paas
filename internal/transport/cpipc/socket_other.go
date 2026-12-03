//go:build !linux

package cpipc

import (
	"context"
	"net"
)

func matchesPeer(_ *net.UnixConn, _ uint32) bool { return false }

func ownedSocketDirectory(string) bool { return false }

func bindSocket(context.Context, string) (*net.UnixListener, error) { return nil, ErrConfig }
