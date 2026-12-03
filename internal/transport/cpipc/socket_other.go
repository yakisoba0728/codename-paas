//go:build !linux

package cpipc

import "net"

func matchesPeer(_ *net.UnixConn, _ uint32) bool { return false }

func ownedSocketDirectory(string) bool { return false }
