package buildkit

import (
	"context"
	"errors"
	"math"
	"syscall"

	"golang.org/x/sys/unix"
)

// errNetfilterOverrun reports that nf_tables events were dropped, so the
// subscription no longer covers every ruleset change.
var errNetfilterOverrun error = unix.ENOBUFS

func openNetfilter() (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_NETFILTER)
	if err != nil {
		return -1, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1 << (unix.NFNLGRP_NFTABLES - 1)}); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func netfilterReloads(fd int) watchReloads {
	return func(ctx context.Context, notify func()) error {
		if fd < 0 || fd > math.MaxInt32 {
			return ErrInput
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		buffer := make([]byte, 64<<10)
		for ctx.Err() == nil {
			ready, err := unix.Poll(poll, 1000)
			if errors.Is(err, unix.EINTR) || (ready == 0 && err == nil) {
				continue
			}
			if err != nil {
				return err
			}
			if err := readNetfilter(fd, buffer, notify); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
}

func readNetfilter(fd int, buffer []byte, notify func()) error {
	n, _, flags, from, err := unix.Recvmsg(fd, buffer, nil, 0)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
		return nil
	}
	if err != nil {
		return err
	}
	source, ok := from.(*unix.SockaddrNetlink)
	if !ok || source.Pid != 0 {
		return nil
	}
	return netfilterPacket(flags, buffer[:n], notify)
}

func netfilterPacket(flags int, packet []byte, notify func()) error {
	if flags&unix.MSG_TRUNC != 0 {
		return errNetfilterOverrun
	}
	return nftChanges(packet, notify)
}

func nftChanges(packet []byte, notify func()) error {
	messages, err := syscall.ParseNetlinkMessage(packet)
	if err != nil {
		return err
	}
	for _, message := range messages {
		switch {
		case message.Header.Type == unix.NLMSG_OVERRUN || message.Header.Type == unix.NLMSG_ERROR:
			return errNetfilterOverrun
		case message.Header.Type>>8 == unix.NFNL_SUBSYS_NFTABLES:
			notify()
		}
	}
	return nil
}

func closeNetfilter(fd int) { _ = unix.Close(fd) }
