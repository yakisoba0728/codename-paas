package ports

import "github.com/codename-dev/codename/internal/platform/work"

type TunnelConnectorBinding struct {
	Installation, Organization, Operation, Target, Agent work.ID
	Tunnel, Group, Remote, Secret, Version, Session      work.ID
	Policy, Trust, Enrollment, Generation                work.Generation
	Fence                                                work.ResourceFence
	Step                                                 work.StepNumber
	Retire                                               bool
	DeliveryKey                                          work.Digest
}
