//go:build linux

package buildkit

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"
)

var errEngineSilent = errors.New("docker did not answer the events request")

type watchReloads func(context.Context, func()) error

func builderDockerClient(socket string) (*client.Client, error) {
	return client.New(client.WithHost("unix://" + socket))
}

func (b *Builder) serveSubscription(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	docker, err := builderDockerClient(b.socketPath)
	if err != nil {
		return err
	}
	defer func() { _ = docker.Close() }()
	nft, err := openNetfilter()
	if err != nil {
		return fmt.Errorf("subscribe to nf_tables: %w", err)
	}
	defer closeNetfilter(nft)
	firewall, err := openFirewalld(ctx)
	if err != nil {
		return fmt.Errorf("subscribe to firewalld: %w", err)
	}
	if firewall != nil {
		defer func() { _ = firewall.Close() }()
	}
	engine, release := engineReloads(ctx, docker, commandTimeout)
	defer release()
	watches := []watchReloads{engine, netfilterReloads(nft)}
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

// engineReloads subscribes to the engine's events. Events returns once the
// engine has answered the request, so an engine that stays silent for patience
// ends the stream and the subscription is retried instead of running without
// Docker events.
func engineReloads(ctx context.Context, docker *client.Client, patience time.Duration) (watchReloads, func()) {
	request, abort := context.WithCancelCause(ctx)
	answer := time.AfterFunc(patience, func() { abort(errEngineSilent) })
	stream := docker.Events(request, client.EventsListOptions{
		Filters: make(client.Filters).Add("type", "network", "daemon", "container"),
	})
	answer.Stop()
	return dockerReloads(request, stream), func() { abort(nil) }
}

func dockerReloads(request context.Context, stream client.EventsResult) watchReloads {
	return func(ctx context.Context, notify func()) error {
		helpers := make(map[string]bool)
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case err := <-stream.Err:
				return fmt.Errorf("docker events disconnected: %w", cmp.Or(context.Cause(request), err))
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
