package github

import (
	"context"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/transport/egress/githubread"
)

// Checkout stages only the independently verified commit without storing Git credentials.
func (c *Client) Checkout(ctx context.Context, source Source, appJWT secretvalue.Value, commit, subdir, destination string) error {
	if c == nil || c.send == nil || !githubread.ValidCheckout(commit, subdir, destination) {
		return ErrInput
	}
	return c.withSource(ctx, source, appJWT, func(endpoint string, token secretvalue.Value) error {
		return c.reader.CheckoutRepository(ctx, source.Branch, endpoint, token, commit, subdir, destination)
	})
}
