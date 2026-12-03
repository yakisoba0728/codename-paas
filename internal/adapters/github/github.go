package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/codename-dev/codename/internal/domain/supply"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

const (
	apiOrigin    = "https://api.github.com"
	PollInterval = time.Minute
)

var (
	ErrInput    = errors.New("invalid approved GitHub source or credential")
	ErrResponse = errors.New("invalid GitHub API response")
	ErrCommit   = errors.New("commit is outside the approved branch")
	repoSegment = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	commitSHA   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	tokenText   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

type scopedCall func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error)

type Client struct {
	send       scopedCall
	mu         sync.Mutex
	pollTokens map[pollIdentity]pollToken
}

// New receives the scoped egress call from composition.
func New(send scopedCall) *Client {
	return &Client{send: send, pollTokens: make(map[pollIdentity]pollToken)}
}

type response struct {
	status int
	header map[string][]string
	body   []byte
}

type Source struct {
	InstallationID int64
	RepositoryID   int64
	Branch         string
}

type Repository struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Archived      bool   `json:"archived"`
}

type PollResult struct {
	Commit      string
	ETag        string
	NotModified bool
}

func (source Source) valid() bool {
	return source.InstallationID > 0 && source.RepositoryID > 0 && supply.ValidBranch(source.Branch)
}

func (repo Repository) endpoint() string {
	return apiOrigin + "/repos/" + repo.FullName
}

func validRepoSegment(segment string) bool {
	return repoSegment.MatchString(segment) && segment != "." && segment != ".."
}

// ValidBranch reports whether branch is an approved Git branch name.

func validCommit(value string) bool {
	return commitSHA.MatchString(value) && strings.Trim(value, "0") != ""
}

func (c *Client) Repository(ctx context.Context, source Source, appJWT secretvalue.Value) (Repository, error) {
	var repository Repository
	err := c.withReadToken(ctx, source, appJWT, func(repo Repository, _ secretvalue.Value, _ time.Time) error {
		repository = repo
		return nil
	})
	return repository, err
}

func (c *Client) repository(ctx context.Context, repositoryID int64, token secretvalue.Value) (Repository, error) {
	const endpoint = apiOrigin + "/installation/repositories"
	var accessible struct {
		Total        int `json:"total_count"`
		Repositories []Repository
	}
	response, err := c.request(ctx, endpoint, endpoint+"?per_page=2", "GET", token, "", nil)
	if err != nil {
		return Repository{}, err
	}
	if err := decode(response, 200, &accessible); err != nil {
		return Repository{}, err
	}
	if accessible.Total != 1 || len(accessible.Repositories) != 1 {
		return Repository{}, ErrResponse
	}
	repo := accessible.Repositories[0]
	owner, name, _ := strings.Cut(repo.FullName, "/")
	if repo.ID != repositoryID || !validRepoSegment(owner) || !validRepoSegment(name) || !supply.ValidBranch(repo.DefaultBranch) {
		return Repository{}, ErrResponse
	}
	return repo, nil
}

func (c *Client) Poll(ctx context.Context, source Source, appJWT secretvalue.Value, etag string) (PollResult, error) {
	if !source.valid() || !validETag(etag) {
		return PollResult{}, ErrInput
	}
	key := pollIdentity{source.InstallationID, source.RepositoryID}
	if cached, ok := c.pollToken(key); ok {
		defer cached.token.Destroy()
		result, err := c.poll(ctx, source, cached.endpoint, cached.token, etag)
		if err != nil {
			c.evictPollToken(key, cached.expires)
		}
		return result, err
	}
	var result PollResult
	err := c.withReadToken(ctx, source, appJWT, func(repo Repository, token secretvalue.Value, expires time.Time) error {
		var err error
		result, err = c.poll(ctx, source, repo.endpoint(), token, etag)
		if err == nil {
			c.cachePollToken(key, repo.endpoint(), token, expires)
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

func (c *Client) poll(ctx context.Context, source Source, endpoint string, token secretvalue.Value, etag string) (PollResult, error) {
	branch := "refs/heads/" + source.Branch
	address := endpoint + "/git/ref/heads/" + source.Branch
	response, err := c.request(ctx, address, address, "GET", token, etag, nil)
	if err != nil {
		return PollResult{}, err
	}
	if response.status == 304 && etag != "" {
		defer clear(response.body)
		return PollResult{ETag: etag, NotModified: true}, nil
	}

	var result struct {
		Ref    string
		Object struct{ Type, SHA string }
	}
	if err := decode(response, 200, &result); err != nil {
		return PollResult{}, err
	}
	if result.Ref != branch || result.Object.Type != "commit" || !validCommit(result.Object.SHA) {
		return PollResult{}, ErrResponse
	}
	poll := PollResult{Commit: result.Object.SHA}
	etags := response.header["Etag"]
	if len(etags) == 1 && validETag(etags[0]) {
		poll.ETag = etags[0]
	} else if len(etags) > 0 {
		return PollResult{}, ErrResponse
	}
	return poll, nil
}

// VerifyCommit resolves the branch again before accepting a webhook or poll hint.
func (c *Client) VerifyCommit(ctx context.Context, source Source, appJWT secretvalue.Value, candidate string) error {
	if !validCommit(candidate) {
		return ErrInput
	}
	return c.withSource(ctx, source, appJWT, func(endpoint string, token secretvalue.Value) error {
		return c.verifyCommit(ctx, source, endpoint, token, candidate)
	})
}

func (c *Client) verifyCommit(ctx context.Context, source Source, endpoint string, token secretvalue.Value, candidate string) error {
	head, err := c.poll(ctx, source, endpoint, token, "")
	if err != nil || head.Commit == candidate {
		return err
	}
	address := endpoint + "/compare/" + head.Commit + "..." + candidate
	response, err := c.request(ctx, address, address+"?per_page=1", "GET", token, "", nil)
	if err != nil {
		return err
	}
	var comparison struct {
		Status    string
		MergeBase struct{ SHA string } `json:"merge_base_commit"`
	}
	if err := decode(response, 200, &comparison); err != nil {
		return err
	}
	if comparison.Status != "behind" || comparison.MergeBase.SHA != candidate {
		return ErrCommit
	}
	return nil
}

func (c *Client) withSource(ctx context.Context, source Source, appJWT secretvalue.Value, use func(string, secretvalue.Value) error) error {
	return c.withReadToken(ctx, source, appJWT, func(repo Repository, token secretvalue.Value, _ time.Time) error {
		return use(repo.endpoint(), token)
	})
}

func (c *Client) request(ctx context.Context, scope, address, method string, token secretvalue.Value, etag string, body []byte) (response, error) {
	header := map[string][]string{
		"Accept":               {"application/vnd.github+json"},
		"X-Github-Api-Version": {"2026-03-10"},
	}
	if len(body) != 0 {
		header["Content-Type"] = []string{"application/json"}
	}
	if etag != "" {
		header["If-None-Match"] = []string{etag}
	}
	var result response
	err := token.Reveal(func(value []byte) error {
		if len(value) > 8192 || !tokenText.Match(value) {
			return ErrInput
		}
		header["Authorization"] = []string{"Bearer " + string(value)}
		defer delete(header, "Authorization")
		var err error
		result.status, result.header, result.body, err = c.send(ctx, scope, method, address, header, body)
		return err
	})
	return result, err
}

func decode(response response, expectedStatus int, output any) error {
	defer clear(response.body)
	if response.status != expectedStatus {
		return fmt.Errorf("%w: status %d", ErrResponse, response.status)
	}
	if len(response.body) > 1<<20 || json.Unmarshal(response.body, output) != nil {
		return ErrResponse
	}
	return nil
}

func validETag(value string) bool {
	if value == "" {
		return true
	}
	if len(value) > 1024 {
		return false
	}
	value = strings.TrimPrefix(value, "W/")
	if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
		return false
	}
	for _, char := range []byte(value[1 : len(value)-1]) {
		if char < 0x21 || char > 0x7e || char == '"' {
			return false
		}
	}
	return true
}
