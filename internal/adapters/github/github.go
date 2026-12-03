package github

import (
	"context"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/transport/egress/githubread"
)

const PollInterval = time.Minute

var (
	ErrInput    = githubread.ErrInput
	ErrResponse = githubread.ErrResponse
	ErrCommit   = githubread.ErrCommit
)

type scopedCall = githubread.Call
type Repository = githubread.Repository
type PollResult = githubread.PollResult

type Client struct {
	send       scopedCall
	reader     *githubread.Reader
	mu         sync.Mutex
	pollTokens map[pollIdentity]pollToken
}

// New receives the scoped egress call from composition.
func New(send scopedCall) *Client {
	return &Client{send: send, reader: githubread.New(send), pollTokens: make(map[pollIdentity]pollToken)}
}

type Source struct {
	InstallationID int64
	RepositoryID   int64
	Branch         string
}

func (source Source) valid() bool {
	return source.InstallationID > 0 && source.RepositoryID > 0 && validate.GitBranch(source.Branch)
}

func (c *Client) Repository(ctx context.Context, source Source, appJWT secretvalue.Value) (Repository, error) {
	var repository Repository
	err := c.withReadToken(ctx, source, appJWT, func(repo Repository, _ secretvalue.Value, _ time.Time) error {
		repository = repo
		return nil
	})
	return repository, err
}

func (c *Client) Poll(ctx context.Context, source Source, appJWT secretvalue.Value, etag string) (PollResult, error) {
	if !source.valid() || !githubread.ValidETag(etag) {
		return PollResult{}, ErrInput
	}
	key := pollIdentity{source.InstallationID, source.RepositoryID}
	if cached, ok := c.pollToken(key); ok {
		defer cached.token.Destroy()
		result, err := c.reader.Poll(ctx, source.Branch, cached.endpoint, cached.token, etag)
		if err != nil {
			c.evictPollToken(key, cached.expires)
		}
		return result, err
	}
	var result PollResult
	err := c.withReadToken(ctx, source, appJWT, func(repo Repository, token secretvalue.Value, expires time.Time) error {
		var err error
		result, err = c.reader.Poll(ctx, source.Branch, repo.Endpoint(), token, etag)
		if err == nil {
			c.cachePollToken(key, repo.Endpoint(), token, expires)
		}
		return err
	})
	return result, err
}

// Head makes an unconditional lookup of the approved branch for webhook admission.
func (c *Client) Head(ctx context.Context, source Source, appJWT secretvalue.Value) (string, error) {
	result, err := c.Poll(ctx, source, appJWT, "")
	return result.Commit, err
}

// VerifyCommit resolves the branch again before accepting a webhook or poll hint.
func (c *Client) VerifyCommit(ctx context.Context, source Source, appJWT secretvalue.Value, candidate string) error {
	if !githubread.ValidCommit(candidate) {
		return ErrInput
	}
	return c.withSource(ctx, source, appJWT, func(endpoint string, token secretvalue.Value) error {
		return c.reader.VerifyCommit(ctx, source.Branch, endpoint, token, candidate)
	})
}

func (c *Client) withSource(ctx context.Context, source Source, appJWT secretvalue.Value, use func(string, secretvalue.Value) error) error {
	return c.withReadToken(ctx, source, appJWT, func(repo Repository, token secretvalue.Value, _ time.Time) error {
		return use(repo.Endpoint(), token)
	})
}
