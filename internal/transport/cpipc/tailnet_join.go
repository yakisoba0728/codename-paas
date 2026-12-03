package cpipc

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

const claimTailnetJoin = "/v1/tailnet-join/claim"
const tailnetReadiness = "/v1/tailnet-join/ready"

type tailnetClaimReply struct {
	Key       []byte
	ExpiresAt time.Time
}

func StartTailnetJoin(ctx context.Context, endpoint Endpoint, claim ports.TailnetJoinRedeemer) (*Server, error) {
	if claim == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{claimTailnetJoin: tailnetClaimHandler(claim, true)})
}

func StartEdgeChecks(ctx context.Context, endpoint Endpoint, claim ports.TailnetJoinRedeemer, check ProviderCheck, tailnetReady bool) (*Server, error) {
	if claim == nil || check == nil {
		return nil, ErrConfig
	}
	return serve(ctx, endpoint, map[string]handler{
		tailnetReadiness: procedure(func(context.Context, struct{}) (bool, error) { return tailnetReady, nil }),
		verifyProvider: procedure(func(ctx context.Context, req providerCheckRequest) (ports.ScopeReport, error) {
			report, err := check(ctx, req.Organization, req.Account)
			if errors.Is(err, errcode.PROVIDER001) || errors.Is(err, errcode.RES001) {
				return report, ErrDenied
			}
			return report, err
		}),
		claimTailnetJoin: tailnetClaimHandler(claim, tailnetReady),
	})
}

func tailnetClaimHandler(claim ports.TailnetJoinRedeemer, ready bool) handler {
	return func(ctx context.Context, body json.RawMessage) (json.RawMessage, error) {
		grant, err := decode[ports.TailnetJoinAdmission](body)
		if !ready || err != nil {
			return nil, ErrDenied
		}
		value, expires, err := claim(ctx, grant)
		if errors.Is(err, errcode.PLAN002) {
			return nil, ErrDenied
		}
		if err != nil {
			return nil, err
		}
		defer value.Destroy()
		var reply []byte
		err = value.Reveal(func(raw []byte) error {
			reply, err = json.Marshal(tailnetClaimReply{Key: raw, ExpiresAt: expires})
			return err
		})
		return reply, err
	}
}

func TailnetJoinClient(endpoint Endpoint) (ports.TailnetJoinRedeemer, error) {
	if err := endpoint.Validate(); err != nil {
		return nil, err
	}
	return func(ctx context.Context, grant ports.TailnetJoinAdmission) (secretvalue.Value, time.Time, error) {
		reply, err := call[ports.TailnetJoinAdmission, tailnetClaimReply](ctx, endpoint, claimTailnetJoin, grant)
		defer clear(reply.Key)
		if errors.Is(err, ErrDenied) {
			return secretvalue.Value{}, time.Time{}, errcode.PLAN002
		}
		if err != nil || len(reply.Key) == 0 || len(reply.Key) > 1024 || !reply.ExpiresAt.After(time.Now()) {
			return secretvalue.Value{}, time.Time{}, errcode.PROVIDER002
		}
		return secretvalue.New(reply.Key), reply.ExpiresAt, nil
	}, nil
}

func TailnetReady(endpoint Endpoint) func(context.Context) bool {
	return func(ctx context.Context) bool {
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		ready, err := call[struct{}, bool](ctx, endpoint, tailnetReadiness, struct{}{})
		return err == nil && ready
	}
}
