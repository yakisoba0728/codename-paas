package github

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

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
	endpoint, err := source.endpoint()
	if err != nil {
		return err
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
	repo, err := c.repository(ctx, source, endpoint, token)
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
