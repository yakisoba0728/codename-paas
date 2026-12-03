package githubread

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
)

const APIOrigin = "https://api.github.com"

var (
	ErrInput    = errors.New("invalid approved GitHub source or credential")
	ErrResponse = errors.New("invalid GitHub API response")
	ErrCommit   = errors.New("commit is outside the approved branch")
	repoSegment = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	commitSHA   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	tokenText   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

type Response struct {
	Status int
	Header map[string][]string
	Body   []byte
}

type Call func(context.Context, string, string, string, map[string][]string, []byte) (int, map[string][]string, []byte, error)

type Reader struct{ send Call }

func New(send Call) *Reader { return &Reader{send: send} }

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

func (repo Repository) Endpoint() string {
	return APIOrigin + "/repos/" + repo.FullName
}

func validRepoSegment(segment string) bool {
	return repoSegment.MatchString(segment) && segment != "." && segment != ".."
}

func ValidCommit(value string) bool {
	return commitSHA.MatchString(value) && strings.Trim(value, "0") != ""
}

func (c *Reader) Repository(ctx context.Context, repositoryID int64, token secretvalue.Value) (Repository, error) {
	const endpoint = APIOrigin + "/installation/repositories"
	var accessible struct {
		Total        int `json:"total_count"`
		Repositories []Repository
	}
	response, err := c.request(ctx, endpoint, endpoint+"?per_page=2", "GET", token, "", nil)
	if err != nil {
		return Repository{}, err
	}
	if err := Decode(response, 200, &accessible); err != nil {
		return Repository{}, err
	}
	if accessible.Total != 1 || len(accessible.Repositories) != 1 {
		return Repository{}, ErrResponse
	}
	repo := accessible.Repositories[0]
	owner, name, _ := strings.Cut(repo.FullName, "/")
	if repo.ID != repositoryID || !validRepoSegment(owner) || !validRepoSegment(name) || !validate.GitBranch(repo.DefaultBranch) {
		return Repository{}, ErrResponse
	}
	return repo, nil
}

func (c *Reader) Poll(ctx context.Context, branchName string, endpoint string, token secretvalue.Value, etag string) (PollResult, error) {
	if !validate.GitBranch(branchName) || !ValidETag(etag) {
		return PollResult{}, ErrInput
	}
	branch := "refs/heads/" + branchName
	address := endpoint + "/git/ref/heads/" + branchName
	response, err := c.request(ctx, address, address, "GET", token, etag, nil)
	if err != nil {
		return PollResult{}, err
	}
	if response.Status == 304 && etag != "" {
		defer clear(response.Body)
		return PollResult{ETag: etag, NotModified: true}, nil
	}

	var result struct {
		Ref    string
		Object struct{ Type, SHA string }
	}
	if err := Decode(response, 200, &result); err != nil {
		return PollResult{}, err
	}
	if result.Ref != branch || result.Object.Type != "commit" || !ValidCommit(result.Object.SHA) {
		return PollResult{}, ErrResponse
	}
	poll := PollResult{Commit: result.Object.SHA}
	etags := response.Header["Etag"]
	if len(etags) == 1 && ValidETag(etags[0]) {
		poll.ETag = etags[0]
	} else if len(etags) > 0 {
		return PollResult{}, ErrResponse
	}
	return poll, nil
}

func (c *Reader) VerifyCommit(ctx context.Context, branch string, endpoint string, token secretvalue.Value, candidate string) error {
	if !ValidCommit(candidate) {
		return ErrInput
	}
	head, err := c.Poll(ctx, branch, endpoint, token, "")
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
	if err := Decode(response, 200, &comparison); err != nil {
		return err
	}
	if comparison.Status != "behind" || comparison.MergeBase.SHA != candidate {
		return ErrCommit
	}
	return nil
}

// Revoke revokes the same short-lived credential used for checkout.
func (c *Reader) Revoke(ctx context.Context, token secretvalue.Value) error {
	if c == nil || c.send == nil || !ValidBuildToken(token) {
		return ErrInput
	}
	const endpoint = APIOrigin + "/installation/token"
	response, err := c.request(ctx, endpoint, endpoint, "DELETE", token, "", nil)
	if err != nil {
		return err
	}
	if response.Status != 204 {
		return ErrResponse
	}
	return nil
}

func ValidToken(value string) bool {
	return len(value) <= 8192 && tokenText.MatchString(value)
}

func ValidBuildToken(value secretvalue.Value) bool {
	return value.Reveal(func(raw []byte) error {
		if len(raw) > 255 || !tokenText.Match(raw) {
			return ErrInput
		}
		return nil
	}) == nil
}

func (c *Reader) request(ctx context.Context, scope, address, method string, token secretvalue.Value, etag string, body []byte) (Response, error) {
	if c == nil {
		return Response{}, ErrInput
	}
	return Request(ctx, c.send, scope, address, method, token, etag, body)
}

func Request(ctx context.Context, send Call, scope, address, method string, token secretvalue.Value, etag string, body []byte) (Response, error) {
	if send == nil {
		return Response{}, ErrInput
	}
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
	var result Response
	err := token.Reveal(func(value []byte) error {
		if !ValidToken(string(value)) {
			return ErrInput
		}
		header["Authorization"] = []string{"Bearer " + string(value)}
		defer delete(header, "Authorization")
		var err error
		result.Status, result.Header, result.Body, err = send(ctx, scope, method, address, header, body)
		return err
	})
	return result, err
}

func Decode(response Response, expectedStatus int, output any) error {
	defer clear(response.Body)
	if response.Status != expectedStatus {
		return fmt.Errorf("%w: status %d", ErrResponse, response.Status)
	}
	if len(response.Body) > 1<<20 || json.Unmarshal(response.Body, output) != nil {
		return ErrResponse
	}
	return nil
}

func ValidETag(value string) bool {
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
