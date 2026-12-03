package github

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
)

const (
	maxContextFiles = 8192
	maxContextBytes = 128 << 20
	maxBlobBytes    = 512 << 10
)

type treeEntry struct {
	Path, Mode, Type, SHA string
	Size                  int64
}

// Checkout stages only the independently verified commit without storing Git credentials.
func (c *Client) Checkout(ctx context.Context, source Source, appJWT secretvalue.Value, commit, subdir, destination string) error {
	if c == nil || c.send == nil || !validCommit(commit) || !filepath.IsAbs(destination) ||
		(subdir != "" && subdir != "." && !validTreePath(subdir)) {
		return ErrInput
	}
	return c.withSource(ctx, source, appJWT, func(endpoint string, token secretvalue.Value) error {
		return c.checkout(ctx, source, endpoint, token, commit, subdir, destination)
	})
}

// CheckoutWithReadToken accepts only an already issued repository token.
func (c *Client) CheckoutWithReadToken(ctx context.Context, source Source, token secretvalue.Value, commit, subdir, destination string) error {
	if c == nil || c.send == nil || source.RepositoryID <= 0 || !validate.GitBranch(source.Branch) ||
		!validCommit(commit) || !filepath.IsAbs(destination) ||
		(subdir != "" && subdir != "." && !validTreePath(subdir)) || !validBuildToken(token) {
		return ErrInput
	}
	repo, err := c.repository(ctx, source.RepositoryID, token)
	if err != nil {
		return err
	}
	return c.checkout(ctx, source, repo.endpoint(), token, commit, subdir, destination)
}

func (c *Client) checkout(ctx context.Context, source Source, endpoint string, token secretvalue.Value, commit, subdir, destination string) error {
	if err := c.verifyCommit(ctx, source, endpoint, token, commit); err != nil {
		return err
	}
	entries, err := c.readTree(ctx, endpoint, token, commit)
	if err != nil {
		return err
	}
	return c.stageTree(ctx, endpoint, token, entries, subdir, destination)
}

func (c *Client) readTree(ctx context.Context, endpoint string, token secretvalue.Value, commit string) ([]treeEntry, error) {
	address := endpoint + "/git/commits/" + commit
	response, err := c.request(ctx, address, address, "GET", token, "", nil)
	if err != nil {
		return nil, err
	}
	var object struct {
		SHA  string
		Tree struct{ SHA string }
	}
	if err := decode(response, 200, &object); err != nil {
		return nil, err
	}
	if object.SHA != commit || !validCommit(object.Tree.SHA) {
		return nil, ErrResponse
	}

	address = endpoint + "/git/trees/" + object.Tree.SHA
	response, err = c.request(ctx, address, address+"?recursive=1", "GET", token, "", nil)
	if err != nil {
		return nil, err
	}
	var tree struct {
		SHA       string
		Truncated bool
		Tree      []treeEntry
	}
	if err := decode(response, 200, &tree); err != nil {
		return nil, err
	}
	if tree.SHA != object.Tree.SHA || tree.Truncated || len(tree.Tree) > maxContextFiles {
		return nil, ErrResponse
	}
	return tree.Tree, nil
}

func (c *Client) stageTree(ctx context.Context, endpoint string, token secretvalue.Value,
	entries []treeEntry, subdir, destination string) error {
	root, err := os.OpenRoot(destination)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	var total int64
	files := 0
	for _, entry := range entries {
		name, selected := checkoutPath(entry.Path, subdir)
		if !selected {
			continue
		}
		if !validTreePath(name) || !validCommit(entry.SHA) {
			return ErrResponse
		}
		if entry.Type == "tree" && entry.Mode == "040000" {
			continue
		}
		if entry.Type != "blob" || (entry.Mode != "100644" && entry.Mode != "100755") ||
			entry.Size < 0 || entry.Size > maxBlobBytes || total+entry.Size > maxContextBytes {
			return ErrResponse
		}
		if err := c.stageBlob(ctx, endpoint, token, root, name, entry); err != nil {
			return err
		}
		total += entry.Size
		files++
	}
	if files == 0 {
		return ErrResponse
	}
	return nil
}

func (c *Client) stageBlob(ctx context.Context, endpoint string, token secretvalue.Value,
	root *os.Root, name string, entry treeEntry) error {
	address := endpoint + "/git/blobs/" + entry.SHA
	response, err := c.request(ctx, address, address, "GET", token, "", nil)
	if err != nil {
		return err
	}
	var blob struct {
		SHA, Encoding, Content string
		Size                   int64
	}
	if err := decode(response, 200, &blob); err != nil {
		return err
	}
	if blob.SHA != entry.SHA || blob.Encoding != "base64" || blob.Size != entry.Size {
		return ErrResponse
	}
	data, err := base64.StdEncoding.DecodeString(blob.Content)
	if err != nil || int64(len(data)) != blob.Size || gitBlobID(data) != entry.SHA {
		clear(data)
		return ErrResponse
	}
	defer clear(data)
	if err := root.MkdirAll(path.Dir(name), 0o755); err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if entry.Mode == "100755" {
		mode = 0o755
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	n, err := f.Write(data)
	closeErr := f.Close()
	switch {
	case err != nil:
		return err
	case n != len(data):
		return io.ErrShortWrite
	default:
		return closeErr
	}
}

func validTreePath(name string) bool {
	if len(name) > 1024 || path.Clean(name) != name || !filepath.IsLocal(name) ||
		strings.ContainsRune(name, '\\') || strings.ContainsFunc(name, unicode.IsControl) {
		return false
	}
	for _, segment := range strings.Split(name, "/") {
		if segment == "." || segment == ".." || strings.EqualFold(segment, ".git") {
			return false
		}
	}
	return true
}

// GitHub's Git Data API identifies blobs by the Git object SHA-1.
func gitBlobID(data []byte) string {
	hash := sha1.New()
	_, _ = fmt.Fprintf(hash, "blob %d\x00", len(data))
	_, _ = hash.Write(data)
	return hex.EncodeToString(hash.Sum(nil))
}

func checkoutPath(name, prefix string) (string, bool) {
	if prefix == "" || prefix == "." {
		return name, true
	}
	return strings.CutPrefix(name, prefix+"/")
}
