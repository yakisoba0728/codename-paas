package contract_test

import (
	"github.com/codename-dev/codename/internal/platform/clock"
	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/testkit"
	"github.com/codename-dev/codename/internal/transport/egress"
)

var (
	_ ports.Egress   = (*egress.Client)(nil)
	_ ports.Clock    = clock.Real{}
	_ ports.Clock    = (*testkit.Clock)(nil)
	_ ports.IDSource = id.Random{}
	_ ports.IDSource = (*testkit.IDs)(nil)
)
