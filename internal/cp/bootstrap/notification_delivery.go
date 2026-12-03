package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/observability"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
	"github.com/codename-dev/codename/internal/ports/runtime"
)

type NotificationCredential func(context.Context, ports.ApprovedStepRef, ports.SecretVersionRef, func(secretvalue.Value) error) error

type NotificationTests struct {
	Store      *postgres.Store
	Holder     ports.ID
	Egress     ports.Egress
	Credential NotificationCredential
	Next       ports.DispatchHandler
}

func (n NotificationTests) Handle(ctx context.Context, notice ports.DispatchNotice) error {
	key := ports.StepKey{OrganizationID: notice.OrganizationID, OperationID: notice.OperationID,
		Step: notice.Step, TrustGeneration: notice.TrustGeneration, HolderID: n.Holder}
	digest, found, err := n.Store.NotificationTestStep(ctx, key)
	if errors.Is(err, postgres.ErrAlreadyDone) {
		return nil
	}
	if err != nil {
		return err
	}
	if !found {
		return n.Next(ctx, notice)
	}
	if err := n.Store.EnsureStep(ctx, key, digest, ports.ID{}, ports.ID{}); err != nil {
		return err
	}
	lease, err := n.Store.Acquire(ctx, key)
	if err != nil {
		return err
	}
	bounded, cancel := context.WithDeadline(ctx, lease.ExpiresAt)
	defer cancel()
	delivery, claimed, err := n.Store.BeginNotificationTest(bounded, lease)
	if err != nil || !claimed {
		return err
	}
	outcome := n.deliver(bounded, lease, delivery)
	return n.Store.FinishNotificationTest(bounded, lease, outcome)
}

func (n NotificationTests) deliver(ctx context.Context, lease ports.LeaseFence, delivery postgres.NotificationTestDelivery) runtime.Outcome {
	destination, err := ports.ApproveDestination(delivery.Endpoint)
	if err != nil || n.Egress == nil {
		return runtime.OutcomeRejected
	}
	op := ports.ID(lease.Key.OperationID)
	payload, err := json.Marshal(observability.CloudEvent{
		SpecVersion: "1.0", ID: op, Time: delivery.At, Type: "example.codename.notification.test",
		Source: "/api/v1/operations/" + op.String(),
		Data:   observability.EventData{SubjectRef: observability.EventSubject{Kind: "notification", UID: delivery.Channel}, OperationRef: op},
	})
	if err != nil {
		return runtime.OutcomeRejected
	}
	request := ports.BoundedRequest{
		Method: "POST", URL: delivery.Endpoint, Body: payload,
		Header: map[string][]string{"Content-Type": {"application/cloudevents+json"}},
	}
	outcome := runtime.OutcomeRejected
	sent := false
	send := func() {
		if sent {
			return
		}
		sent = true
		response, err := n.Egress.Do(ctx, destination, request)
		switch {
		case err != nil:
			outcome = runtime.OutcomeUnknown
		case response.Status >= 200 && response.Status < 300:
			outcome = runtime.OutcomeObserved
		}
	}
	if delivery.Credential.VersionID == (ports.ID{}) {
		send()
		return outcome
	}
	if n.Credential == nil {
		return runtime.OutcomeRejected
	}
	step := ports.ApprovedStepRef{Key: lease.Key, Fence: lease}
	_ = n.Credential(ctx, step, delivery.Credential, func(credential secretvalue.Value) error {
		return credential.Reveal(func(raw []byte) error {
			if len(raw) == 0 || strings.ContainsAny(string(raw), "\r\n\x00") {
				return ports.ErrDestination
			}
			request.Header["Authorization"] = []string{"Bearer " + string(raw)}
			defer delete(request.Header, "Authorization")
			send()
			return nil
		})
	})
	return outcome
}
