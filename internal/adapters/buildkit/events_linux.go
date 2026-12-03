//go:build linux

package buildkit

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"sync"
	"syscall"

	"github.com/godbus/dbus/v5"
	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
	"golang.org/x/sys/unix"
)

type watchReloads func(context.Context, func()) error

func (b *Builder) serveSubscription(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	docker, err := client.New(client.WithHTTPClient(&http.Client{
		Transport: &http.Transport{ResponseHeaderTimeout: commandTimeout}, CheckRedirect: client.CheckRedirect,
	}), client.WithHost("unix://"+b.socketPath))
	if err != nil {
		return err
	}
	defer func() { _ = docker.Close() }()
	nft, err := openNetfilter()
	if err != nil {
		return fmt.Errorf("subscribe to nf_tables: %w", err)
	}
	defer func() { _ = unix.Close(nft) }()
	firewall, err := openFirewalld(ctx)
	if err != nil {
		return fmt.Errorf("subscribe to firewalld: %w", err)
	}
	if firewall != nil {
		defer func() { _ = firewall.Close() }()
	}
	stream := docker.Events(ctx, client.EventsListOptions{
		Filters: make(client.Filters).Add("type", "network", "daemon", "container"),
	})
	watches := []watchReloads{dockerReloads(stream), netfilterReloads(nft)}
	if firewall != nil {
		watches = append(watches, firewalldReloads(firewall))
	}
	return b.runSubscriptions(ctx, watches)
}

func (b *Builder) runSubscriptions(ctx context.Context, watches []watchReloads) error {
	ctx, cancel := context.WithCancel(ctx)
	events := make(chan struct{}, 1)
	failed := make(chan error, 1)
	var group sync.WaitGroup
	for _, watch := range watches {
		group.Go(func() {
			err := watch(ctx, func() {
				select {
				case events <- struct{}{}:
				default:
				}
			})
			select {
			case failed <- err:
			default:
			}
		})
	}
	done := make(chan error, 1)
	go func() { done <- b.RunIsolationChecks(ctx, events) }()
	select {
	case err := <-failed:
		b.loseCoverage()
		cancel()
		group.Wait()
		close(events)
		return errors.Join(err, <-done)
	case err := <-done:
		cancel()
		group.Wait()
		return err
	}
}

func dockerReloads(stream client.EventsResult) watchReloads {
	return func(ctx context.Context, notify func()) error {
		helpers := make(map[string]bool)
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case err := <-stream.Err:
				return fmt.Errorf("docker events disconnected: %w", err)
			case event := <-stream.Messages:
				if dockerReloadEvent(event, helpers) {
					notify()
				}
			}
		}
	}
}

func dockerReloadEvent(event events.Message, helpers map[string]bool) bool {
	switch string(event.Type) {
	case "container":
		switch string(event.Action) {
		case "create":
			if event.Actor.Attributes[firewallHelperLabel] == "true" {
				helpers[event.Actor.ID] = true
			}
		case "destroy":
			delete(helpers, event.Actor.ID)
		}
	case "network":
		return networkReload(event, helpers)
	case "daemon":
		return event.Action == "reload"
	}
	return false
}

func networkReload(event events.Message, helpers map[string]bool) bool {
	switch string(event.Action) {
	case "connect", "disconnect":
		// Read-only host helpers would otherwise trigger a new check
		// every time they attach to the host network.
		return event.Actor.Attributes["name"] != "host" || !helpers[event.Actor.Attributes["container"]]
	case "create", "destroy", "remove":
		return true
	default:
		return false
	}
}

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
	if flags&unix.MSG_TRUNC != 0 {
		return unix.ENOBUFS
	}
	return nftChanges(buffer[:n], notify)
}

func nftChanges(packet []byte, notify func()) error {
	messages, err := syscall.ParseNetlinkMessage(packet)
	if err != nil {
		return err
	}
	for _, message := range messages {
		switch {
		case message.Header.Type == unix.NLMSG_OVERRUN || message.Header.Type == unix.NLMSG_ERROR:
			return unix.ENOBUFS
		case message.Header.Type>>8 == unix.NFNL_SUBSYS_NFTABLES:
			notify()
		}
	}
	return nil
}

func openFirewalld(ctx context.Context) (*dbus.Conn, error) {
	const path = "/run/dbus/system_bus_socket"
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	conn, err := dbus.Connect("unix:path="+path, dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	const name = "org.fedoraproject.FirewallD1"
	if err := conn.AddMatchSignalContext(ctx, dbus.WithMatchSender(name), dbus.WithMatchInterface(name),
		dbus.WithMatchObjectPath("/org/fedoraproject/FirewallD1"), dbus.WithMatchMember("Reloaded")); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}

func firewalldReloads(conn *dbus.Conn) watchReloads {
	return func(ctx context.Context, notify func()) error {
		reloads := make(chan *dbus.Signal, 1)
		conn.Signal(reloads)
		defer conn.RemoveSignal(reloads)
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-conn.Context().Done():
				return conn.Context().Err()
			case signal := <-reloads:
				if signal != nil && signal.Name == "org.fedoraproject.FirewallD1.Reloaded" {
					notify()
				}
			}
		}
	}
}
