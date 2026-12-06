package rest

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/codename-dev/codename/internal/gen/openapi/server"
	"github.com/codename-dev/codename/internal/model"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

func fleetMetadata(scope ports.TenantScope, object ports.FleetObject, observed *time.Time) server.OrganizationMetadata {
	meta := server.OrganizationMetadata{Uid: server.UID(object.ID), Generation: object.Generation, Name: object.Name,
		Org: server.UID(scope.Ref().OrganizationID)}
	if object.Created != nil {
		meta.CreatedAt = *object.Created
		meta.UpdatedAt = *object.Created
	}
	for _, updated := range []*time.Time{object.Updated, observed} {
		if updated != nil && updated.After(meta.UpdatedAt) {
			meta.UpdatedAt = *updated
		}
	}
	return meta
}

func fleetLabels(raw json.RawMessage) *map[string]server.UntrustedBlock {
	var labels map[string]string
	if json.Unmarshal(raw, &labels) != nil || len(labels) == 0 {
		return nil
	}
	values := make(map[string]server.UntrustedBlock, len(labels))
	for key, label := range labels {
		values[key] = server.UntrustedBlock{Untrusted: true, Source: "server-label", Text: label}
	}
	return &values
}

func fleetCapabilities(raw json.RawMessage) *map[string]server.Capability {
	var values map[string]server.Capability
	if json.Unmarshal(raw, &values) != nil || len(values) == 0 {
		return nil
	}
	return &values
}

func fleetServerView(scope ports.TenantScope, row ports.FleetServer) server.Server {
	meta := fleetMetadata(scope, row.FleetObject, row.LastSeen)
	meta.Labels = fleetLabels(row.Labels)
	spec := server.ServerSpec{Network: server.PrivateNetwork{Provider: server.PrivateNetworkProvider(row.Network)}, Roles: make([]server.AgentRole, 0, len(row.Roles))}
	if row.Network == "tailscale" {
		spec.OpenTailnetAccepted = new(row.OpenTailnetAccepted)
	}
	if row.PrivateAddress != nil {
		spec.Network.PrivateAddress = new(row.PrivateAddress.String())
	}
	for _, role := range row.Roles {
		spec.Roles = append(spec.Roles, server.AgentRole(role))
	}
	status := &server.ServerStatus{Phase: server.CommonPhaseUnknown, Conditions: []server.Condition{}, LastSeenAt: row.LastSeen}
	if row.Decommissioned != nil {
		status.Phase = server.CommonPhaseDecommissioned
		meta.UpdatedAt = *row.Decommissioned
	} else if row.IsolationDegraded {
		status.Phase = server.CommonPhaseDegraded
		status.Conditions = append(status.Conditions, server.Condition{
			Type: "IsolationDegraded", Status: "True", Reason: "IsolationRulesUnsatisfied", LastTransitionTime: meta.UpdatedAt,
		})
	}
	return server.Server{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Server", Metadata: meta, Spec: spec, Status: status}
}

func fleetClusterView(scope ports.TenantScope, row ports.FleetCluster) server.Cluster {
	status := &server.ClusterStatus{Phase: server.CommonPhasePending, Conditions: []server.Condition{}, Capabilities: fleetCapabilities(row.Capabilities)}
	switch {
	case row.Decommissioned != nil:
		status.Phase = server.CommonPhaseDecommissioned
	case row.Verified:
		status.Phase = server.CommonPhaseUnknown
	}
	return server.Cluster{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Cluster", Metadata: fleetMetadata(scope, row.FleetObject, nil),
		Spec: server.ClusterSpec{Distribution: server.ClusterSpecDistribution(row.Distribution), Runtime: "kubernetes"}, Status: status}
}

func fleetTargetView(scope ports.TenantScope, row ports.FleetTarget) server.Target {
	return server.Target{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Target", Metadata: fleetMetadata(scope, row.FleetObject, nil),
		Spec:   server.TargetSpec{Runtime: server.Runtime(row.Runtime), ServerRef: optionalUID(row.Server), ClusterRef: optionalUID(row.Cluster)},
		Status: &server.TargetStatus{Phase: server.CommonPhaseUnknown, Conditions: []server.Condition{}, Capabilities: fleetCapabilities(row.Capabilities)}}
}

func fleetTargetReference(ref ports.FleetTargetRef) server.TargetRef {
	if ref.Cluster != (work.ID{}) {
		return server.TargetRef{Kind: "Cluster", Uid: server.UID(ref.Cluster)}
	}
	return server.TargetRef{Kind: "Server", Uid: server.UID(ref.Server)}
}

func fleetAgentView(scope ports.TenantScope, row ports.FleetAgent) server.Agent {
	meta := fleetMetadata(scope, row.FleetObject, row.LastSeen)
	status := &server.AgentStatus{Phase: server.CommonPhasePending, Conditions: []server.Condition{}, LastSeenAt: row.LastSeen,
		Fingerprint: new("sha256:" + row.Fingerprint.String()), CertificateExpiresAt: row.Expiry}
	if scope.Subject().Kind() == model.SubjectHuman {
		status.IdentityQuarantine = fleetQuarantineView(row.Quarantine)
	}
	if row.Revoked != nil {
		status.Phase = server.CommonPhaseDecommissioned
		meta.UpdatedAt = *row.Revoked
	} else if row.Approved != nil {
		status.Phase = server.CommonPhaseUnknown
	}
	return server.Agent{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Agent", Metadata: meta,
		Spec: server.AgentSpec{TargetRef: fleetTargetReference(row.Target)}, Status: status}
}

func fleetAssignmentView(scope ports.TenantScope, row ports.FleetAssignment) server.Assignment {
	ref := scope.Ref()
	common := fleetMetadata(scope, row.FleetObject, row.Retired)
	meta := server.EnvironmentMetadata{Uid: common.Uid, Name: common.Name, Org: common.Org,
		Project: server.UID(ref.ProjectID), Environment: server.UID(ref.EnvironmentID), Generation: common.Generation,
		CreatedAt: common.CreatedAt, UpdatedAt: common.UpdatedAt}
	status := &server.AssignmentStatus{Phase: server.CommonPhasePending, Conditions: []server.Condition{}}
	if row.Observed != nil {
		status.Phase = server.CommonPhaseReconciled
	}
	if row.Retired != nil {
		status.Phase = server.CommonPhaseDecommissioned
	} else if row.Serving != nil {
		status.Conditions = append(status.Conditions, assignmentServingCondition(*row.Serving))
		if !row.Serving.Ready {
			status.Phase = server.CommonPhaseDegraded
		}
	}
	return server.Assignment{ApiVersion: server.CodenameExamplev1alpha1, Kind: "Assignment", Metadata: meta, Status: status,
		Spec: server.AssignmentSpec{PlacementRef: server.UID(row.Placement), ServerRef: server.UID(row.Server), Slot: row.Slot,
			Reservation: server.ResourceQuantity{Cpu: new(strconv.FormatInt(row.CPUMillis, 10) + "m"), Memory: new(strconv.FormatInt(row.MemoryBytes, 10))}}}
}

func fleetGroupView(scope ports.TenantScope, row ports.FleetGroup) server.PlacementGroup {
	spec := server.PlacementGroupSpec{Runtime: server.Runtime(row.Runtime), EdgeServerRef: optionalUID(row.Edge),
		TargetRefs: make([]server.TargetRef, 0, len(row.Members))}
	if row.Region != "" {
		spec.Region = new(row.Region)
	}
	for _, id := range row.Members {
		kind := server.TargetRefKind("Server")
		if row.Runtime == "kubernetes" {
			kind = "Cluster"
		}
		spec.TargetRefs = append(spec.TargetRefs, server.TargetRef{Kind: kind, Uid: server.UID(id)})
	}
	return server.PlacementGroup{ApiVersion: server.CodenameExamplev1alpha1, Kind: "PlacementGroup", Metadata: fleetMetadata(scope, row.FleetObject, nil),
		Spec: spec, Status: &server.PlacementGroupStatus{Phase: server.CommonPhaseUnknown, Conditions: []server.Condition{}}}
}

func fleetEnrollmentView(_ ports.TenantScope, row ports.FleetEnrollment) server.EnrollmentStatus {
	return server.EnrollmentStatus{Uid: server.UID(row.ID), TargetRef: fleetTargetReference(row.Target),
		Fingerprint: "sha256:" + row.Fingerprint.String(), Generation: row.Generation,
		Phase: server.EnrollmentStatusPhase(row.Phase), ExpiresAt: row.Expires, IdentityQuarantine: fleetQuarantineView(row.Quarantine)}
}

func fleetQuarantineView(record *ports.IdentityQuarantine) *server.AgentIdentityQuarantine {
	if record == nil {
		return nil
	}
	return &server.AgentIdentityQuarantine{
		IncidentId: server.UID(record.ID), DetectedAt: record.DetectedAt,
		PreviousConnection: fleetQuarantineConnection(record.Previous),
		IncomingConnection: fleetQuarantineConnection(record.New),
	}
}

func fleetQuarantineConnection(connection ports.IdentityConnection) server.AgentIdentityQuarantineConnection {
	return server.AgentIdentityQuarantineConnection{
		CertificateFingerprint: "sha256:" + connection.CertificateFingerprint.String(),
		RemoteAddress:          connection.Address.String(),
	}
}

// assignmentServingCondition shows the edge's signed view of a routed Docker
// slot. An excluded backend is a deficit of the placement: the operator
// restores the node or reviews a relocation. Docker never refills it alone.
func assignmentServingCondition(serving ports.FleetAssignmentServing) server.Condition {
	condition := server.Condition{Type: "Ready", Status: "True", Reason: "EdgeServing", LastTransitionTime: serving.ObservedAt,
		Message: new(fmt.Sprintf("edge serves %d of %d desired replicas", serving.ReadyReplicas, serving.Desired))}
	if !serving.Ready {
		condition.Status, condition.Reason = "False", "EdgeExcluded"
	}
	return condition
}
