package runtime

import "context"

type RuntimePlanner interface {
	Validate(ResolvedPlacement, CapabilitySet) Diagnostics
	Plan(ResolvedPlacement, Observation) (RuntimePlan, error)
}
type RuntimeExecutor interface {
	Capabilities(context.Context, TargetRef) (CapabilitySet, error)
	Observe(context.Context, TargetRef, ResourceRef) (Observation, error)
	Apply(context.Context, VerifiedEnvelope) (Receipt, error)
}
type ClusterVerifier interface {
	VerifyCluster(context.Context, TargetRef) (CapabilitySet, error)
}

type RouteRenderer interface {
	Validate(RouteIntent, CapabilitySet) Diagnostics
	Prepare(context.Context, LastKnownRoute, RouteIntent) (PreparedRoute, error)
	Apply(context.Context, VerifiedEnvelope, PreparedRoute) (RouteReceipt, error)
	Observe(context.Context, ResourceRef) (RouteObservation, error)
}
type DataPlaneProbe interface {
	ProbePrivate(context.Context, ApprovedEndpoint) (Connectivity, error)
	ProbePublic(context.Context, ApprovedHostname, ExpectedService) (PublicProbe, error)
}
type Builder interface {
	Capabilities(context.Context) (BuilderCapabilities, error)
	Build(context.Context, VerifiedEnvelope, BuildIntent, BuildLogSink) (PublishedArtifact, error)
	Observe(context.Context, BuildRef) (BuildObservation, error)
}
type LocalJournal interface {
	Snapshot(context.Context) (JournalCheckpoint, error)
	Accept(context.Context, VerifiedEnvelope) (StoredReceipt, error)
	Complete(context.Context, WorkKey, TargetRef, Digest, Receipt) (StoredReceipt, error)
	Reconcile(context.Context, WorkKey, ObservedEffect) (StoredReceipt, error)
	ConfirmAck(context.Context, ReportAck) error
}
