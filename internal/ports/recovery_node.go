package ports

import "github.com/codename-dev/codename/internal/platform/work"

type RecoveryNodeRequest struct {
	Installation, Organization, Agent, Enrollment ID
	TrustGeneration                               work.Generation
}
