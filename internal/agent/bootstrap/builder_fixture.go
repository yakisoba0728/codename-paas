//go:build integration

package bootstrap

import (
	"context"
	"io"
	"sync"
)

func ServeBuilderFixture(ctx context.Context, config RuntimeConfig, session RuntimeSession, gateway string, send buildOutbound, ready chan<- struct{}) error {
	config.builderOutbound = send
	var once sync.Once
	config.builderStatus = func(held bool, err error) {
		logBuilderIsolation(held, err)
		if !held {
			once.Do(func() { close(ready) })
		}
	}
	runtime, err := OpenRuntimeSession(ctx, config, session)
	if err != nil {
		return err
	}
	defer runtime.Close()
	return runtime.runBuilder(ctx, gateway, io.Discard)
}
