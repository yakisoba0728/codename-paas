package registry

import (
	"context"
	"fmt"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/transport/egress/ociregistry"
)

var (
	ErrReference = ociregistry.ErrReference
	ErrManifest  = ociregistry.ErrManifest
	ErrNotFound  = ociregistry.ErrNotFound
)

type PinnedImage = ociregistry.PinnedImage
type scopedCall = ociregistry.Call

type Client struct {
	*ociregistry.Client
	send scopedCall
}

func New(origin, name string, send scopedCall) (*Client, error) {
	client, err := ociregistry.New(origin, name, send)
	if err != nil {
		return nil, err
	}
	return &Client{Client: client, send: send}, nil
}

// Deleter binds GC to the configured registry repository and its write credential.
type Deleter struct {
	Client     *Client
	Credential secretvalue.Value
}

func (d Deleter) Delete(ctx context.Context, digest work.Digest) error {
	if d.Client == nil || d.Client.send == nil || digest == (work.Digest{}) {
		return ErrReference
	}
	response, err := ociregistry.Request(ctx, d.Client.send, "DELETE", d.Client.ManifestEndpoint()+"/sha256:"+digest.String(),
		make(map[string][]string), nil, d.Credential)
	if err != nil {
		return err
	}
	switch response.Status() {
	case 202, 404:
		return nil
	default:
		return &DeleteResponseError{Status: response.Status()}
	}
}

// DeleteResponseError records a registry rejection without retaining its headers or body.
type DeleteResponseError struct {
	Status int
}

func (e *DeleteResponseError) Unwrap() error { return ErrManifest }
func (e *DeleteResponseError) Error() string {
	return fmt.Sprintf("%v: status %d", ErrManifest, e.Status)
}

// ClientRejection reports a client error that leaves the deletion unconfirmed.
func (e *DeleteResponseError) ClientRejection() bool {
	return e.Status >= 400 && e.Status < 500 && e.Status != 404
}

func (d Deleter) CollectionRepository() string {
	if d.Client == nil {
		return ""
	}
	return d.Client.Repository()
}
