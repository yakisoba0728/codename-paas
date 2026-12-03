package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

type tokenRequest struct {
	RepositoryIDs []int64           `json:"repository_ids"`
	Permissions   map[string]string `json:"permissions"`
}

type tokenResponse struct {
	Token        string            `json:"token"`
	ExpiresAt    time.Time         `json:"expires_at"`
	Permissions  map[string]string `json:"permissions"`
	Repositories []struct{ ID int64 }
}

// WithReadToken exposes installation material only after checking the approved
// repository identity with the scoped token. The token is destroyed on return.
func (c *Client) WithReadToken(ctx context.Context, source Source, appJWT secretvalue.Value, use func(secretvalue.Value, time.Time) error) error {
	return c.withReadToken(ctx, source, appJWT, func(_ Repository, value secretvalue.Value, expires time.Time) error {
		return use(value, expires)
	})
}

func (c *Client) withReadToken(ctx context.Context, source Source, appJWT secretvalue.Value, use func(Repository, secretvalue.Value, time.Time) error) error {
	if !source.valid() {
		return ErrInput
	}
	address := fmt.Sprintf("%s/app/installations/%d/access_tokens", apiOrigin, source.InstallationID)
	body, err := json.Marshal(tokenRequest{
		RepositoryIDs: []int64{source.RepositoryID},
		Permissions:   map[string]string{"contents": "read"},
	})
	if err != nil {
		return err
	}
	response, err := c.request(ctx, address, address, "POST", appJWT, "", body)
	if err != nil {
		return err
	}
	var issued tokenResponse
	if err := decode(response, 201, &issued); err != nil {
		return err
	}
	now := time.Now()
	if len(issued.Token) > 8192 || !tokenText.MatchString(issued.Token) || !issued.ExpiresAt.After(now) ||
		issued.ExpiresAt.After(now.Add(time.Hour+time.Minute)) || !readPermissions(issued.Permissions) ||
		(issued.Repositories != nil && (len(issued.Repositories) != 1 || issued.Repositories[0].ID != source.RepositoryID)) {
		return ErrResponse
	}
	plaintext := []byte(issued.Token)
	token := secretvalue.New(plaintext)
	clear(plaintext)
	defer token.Destroy()
	repo, err := c.repository(ctx, source.RepositoryID, token)
	if err != nil {
		return err
	}
	return use(repo, token, issued.ExpiresAt)
}

func readPermissions(permissions map[string]string) bool {
	for name, permission := range permissions {
		if (name != "contents" && name != "metadata") || permission != "read" {
			return false
		}
	}
	return permissions["contents"] == "read"
}

// WithBuildReadToken checks the application's repository claim before exposing material for delivery.
func (c *Client) WithBuildReadToken(ctx context.Context, source Source, claim, commit string, appJWT secretvalue.Value,
	use func(secretvalue.Value) error) error {
	if c == nil || c.send == nil || !validCommit(commit) || use == nil {
		return ErrInput
	}
	return c.withReadToken(ctx, source, appJWT, func(repo Repository, token secretvalue.Value, _ time.Time) error {
		if "https://github.com/"+repo.FullName != claim || !validBuildToken(token) {
			return errcode.New(errcode.RUN002, ErrRepositoryClaim)
		}
		if err := c.verifyCommit(ctx, source, repo.endpoint(), token, commit); err != nil {
			return err
		}
		return use(token)
	})
}

var ErrRepositoryClaim = errors.New("GitHub repository differs from the approved source claim")

// RevokeBuildReadToken revokes the same short-lived credential used for checkout.
func (c *Client) RevokeBuildReadToken(ctx context.Context, token secretvalue.Value) error {
	if c == nil || c.send == nil || !validBuildToken(token) {
		return ErrInput
	}
	const endpoint = apiOrigin + "/installation/token"
	response, err := c.request(ctx, endpoint, endpoint, "DELETE", token, "", nil)
	if err != nil {
		return err
	}
	if response.status != 204 {
		return ErrResponse
	}
	return nil
}

func validBuildToken(value secretvalue.Value) bool {
	return value.Reveal(func(raw []byte) error {
		if len(raw) > 255 || !tokenText.Match(raw) {
			return ErrInput
		}
		return nil
	}) == nil
}
