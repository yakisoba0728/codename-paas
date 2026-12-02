package tailscale

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/ports"
)

type keyCapabilities struct {
	Devices struct {
		Create struct {
			Reusable      bool     `json:"reusable"`
			Preauthorized bool     `json:"preauthorized"`
			Ephemeral     bool     `json:"ephemeral"`
			Tags          []string `json:"tags"`
		} `json:"create"`
	} `json:"devices"`
}

type issuedResponse struct {
	ID           string          `json:"id"`
	Key          json.RawMessage `json:"key"`
	Created      time.Time       `json:"created"`
	Expires      time.Time       `json:"expires"`
	Capabilities keyCapabilities `json:"capabilities"`
}

type KeyBinding struct {
	Account    ports.ProviderAccountRef
	Enrollment ports.EnrollmentRef
	ID         string
}

func validEnrollment(ref ports.EnrollmentRef) bool {
	return ref.OperationID != (ports.OperationID{}) && ref.NodeID != (ports.ID{})
}

func (c *Client) IssueOneOffKey(ctx context.Context, ref ports.EnrollmentRef, tags ports.TagSet, expires time.Time) (*ports.JoinMaterial, error) {
	material, _, err := c.Issue(ctx, ref, tags, expires)
	return material, err
}

func (c *Client) Issue(ctx context.Context, ref ports.EnrollmentRef, tags ports.TagSet, expires time.Time) (*ports.JoinMaterial, KeyBinding, error) {
	now := time.Now()
	if !approvedTags(tags) {
		return nil, KeyBinding{}, errcode.PROVIDER001
	}
	if !validEnrollment(ref) || expires.Sub(now) > 10*time.Minute || expires.Sub(now) < time.Second {
		return nil, KeyBinding{}, errcode.REQ006
	}
	token, existing, err := c.joinAccess(ctx)
	if err != nil {
		return nil, KeyBinding{}, err
	}
	defer token.Destroy()
	seconds := int64(time.Until(expires) / time.Second)
	if seconds < 1 {
		return nil, KeyBinding{}, errcode.REQ006
	}
	return c.issue(ctx, token, ref, seconds, existing)
}

func (c *Client) issue(ctx context.Context, token secretvalue.Value, ref ports.EnrollmentRef, seconds int64, existing []listedKey) (*ports.JoinMaterial, KeyBinding, error) {
	var req struct {
		Capabilities  keyCapabilities `json:"capabilities"`
		ExpirySeconds int64           `json:"expirySeconds"`
	}
	req.Capabilities.Devices.Create.Preauthorized = true
	req.Capabilities.Devices.Create.Tags = []string{serverTag}
	req.ExpirySeconds = seconds
	body, err := json.Marshal(req)
	if err != nil {
		return nil, KeyBinding{}, errcode.REQ006
	}
	var result issuedResponse
	defer func() { clear(result.Key) }()
	if err := c.authorized(ctx, token, "POST", c.keysPath(), body, &result); err != nil {
		// No repeat or recovery by listing: key plaintext is only returned by creation.
		return nil, KeyBinding{}, err
	}
	if !keyID(result.ID) || slices.Contains(existing, listedKey{ID: result.ID}) {
		return nil, KeyBinding{}, &Failure{unknown: true, code: errcode.PROVIDER002}
	}
	binding := KeyBinding{Account: c.scope.Account, Enrollment: ref, ID: result.ID}
	material, err := bindMaterial(result, ref, time.Duration(seconds)*time.Second)
	if err == nil {
		return material, binding, nil
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if revokeErr := c.revoke(cleanup, token, result.ID); revokeErr != nil {
		return nil, binding, errors.Join(err, revokeErr)
	}
	return nil, KeyBinding{}, err
}

func bindMaterial(result issuedResponse, ref ports.EnrollmentRef, lifetime time.Duration) (*ports.JoinMaterial, error) {
	caps := result.Capabilities.Devices.Create
	if caps.Reusable || !caps.Preauthorized || caps.Ephemeral || !approvedTags(caps.Tags) ||
		result.Created.IsZero() || !result.Expires.After(time.Now()) || !result.Expires.After(result.Created) || result.Expires.Sub(result.Created) > lifetime {
		return nil, errcode.PROVIDER001
	}
	value, err := jsonSecret(result.Key)
	if err != nil {
		return nil, err
	}
	material, err := ports.NewJoinMaterial(ref, value)
	if err != nil {
		value.Destroy()
		return nil, errcode.SECRET001
	}
	return material, nil
}

func (c *Client) Revoke(ctx context.Context, ref ports.EnrollmentRef, binding KeyBinding) error {
	if !validEnrollment(ref) || binding.Account != c.scope.Account || binding.Enrollment != ref || !keyID(binding.ID) {
		return errcode.PROVIDER001
	}
	token, _, err := c.joinAccess(ctx)
	if err != nil {
		return err
	}
	defer token.Destroy()
	return c.revoke(ctx, token, binding.ID)
}

func (c *Client) revoke(ctx context.Context, token secretvalue.Value, id string) error {
	err := c.authorized(ctx, token, "DELETE", c.keysPath()+"/"+id, nil, nil)
	if isStatus(err, 404) {
		return nil
	}
	return err
}

func keyID(id string) bool {
	return identifier(id) && !strings.HasPrefix(id, "tskey-")
}
