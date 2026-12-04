//go:build linux && integration

package e2e

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	r6GitHubHost = "api.github.com"
	r6Repo       = "example/r6-fixture"
	r6App        = "11"
	r6Install    = 12
	r6Repository = 34
	r6Commit     = "b9270511f153627ba7e530b68cbae86e6ed54f00"
	r6Tree       = "15d25a1d891c610adf94c2aa2278b911489f7341"
	r6Dockerfile = `FROM scratch
ADD shell.tar.gz /
ADD loader.tar.gz /
COPY hello.txt /hello.txt
EXPOSE 8080
HEALTHCHECK --interval=1s --timeout=2s CMD ["/bin/busybox", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/"]
ENTRYPOINT ["/bin/busybox", "nc", "-lk", "-p", "8080", "-e", "/reply"]
`
	r6BuildInput = "codename R6 fixture\n"
)

type r6GitHub struct {
	appKey *rsa.PublicKey
	blobs  map[string]string
	tree   []map[string]any
	mu     sync.Mutex
	tokens map[string]time.Time
}

func newR6GitHub(appKey *rsa.PublicKey, files map[string]string) *r6GitHub {
	peer := &r6GitHub{appKey: appKey, blobs: map[string]string{}, tokens: map[string]time.Time{}}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		content := files[name]
		// The Git Data API uses the Git blob object identifier.
		blob := sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(content), content))
		id := hex.EncodeToString(blob[:])
		peer.blobs[id] = content
		peer.tree = append(peer.tree, map[string]any{"path": name, "mode": "100644", "type": "blob", "sha": id, "size": len(content)})
	}
	return peer
}

func (g *r6GitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/ready" && r.Method == http.MethodGet {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	token, hasBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !hasBearer {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case path == fmt.Sprintf("/app/installations/%d/access_tokens", r6Install) && r.Method == http.MethodPost:
		g.issue(w, r, token)
	case path == "/installation/token" && r.Method == http.MethodDelete:
		if !g.acceptToken(token, true) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet:
		if !g.acceptToken(token, false) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		g.read(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (g *r6GitHub) issue(w http.ResponseWriter, r *http.Request, jwt string) {
	if !g.validAppJWT(jwt) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var input struct {
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF ||
		!slices.Equal(input.RepositoryIDs, []int64{r6Repository}) ||
		!maps.Equal(input.Permissions, map[string]string{"contents": "read"}) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	token := "ghs_" + rand.Text()
	now := time.Now()
	expires := now.Add(10 * time.Minute).Truncate(time.Second)
	g.mu.Lock()
	maps.DeleteFunc(g.tokens, func(_ string, expiration time.Time) bool { return !expiration.After(now) })
	g.tokens[token] = expires
	g.mu.Unlock()
	r6GitResponse(w, http.StatusCreated, map[string]any{"token": token, "expires_at": expires,
		"permissions": input.Permissions, "repositories": []map[string]int64{{"id": r6Repository}}})
}

func (g *r6GitHub) validAppJWT(jwt string) bool {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 || parts[0] != base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) {
		return false
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || rsa.VerifyPKCS1v15(g.appKey, crypto.SHA256, digest[:], signature) != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Issuer     string `json:"iss"`
		IssuedAt   int64  `json:"iat"`
		Expiration int64  `json:"exp"`
	}
	now := time.Now().Unix()
	return err == nil && json.Unmarshal(raw, &claims) == nil && claims.Issuer == r6App &&
		claims.IssuedAt >= now-600 && claims.IssuedAt <= now && claims.Expiration > now && claims.Expiration <= now+600
}

func (g *r6GitHub) acceptToken(token string, revoke bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.tokens[token].After(time.Now()) {
		return false
	}
	if revoke {
		delete(g.tokens, token)
	}
	return true
}

func (g *r6GitHub) read(w http.ResponseWriter, r *http.Request) {
	const repo = "/repos/" + r6Repo
	var response any
	switch r.URL.Path {
	case "/installation/repositories":
		response = map[string]any{"total_count": 1, "repositories": []map[string]any{
			{"id": r6Repository, "full_name": r6Repo, "default_branch": "main", "private": true},
		}}
	case repo + "/git/ref/heads/main":
		const tag = `"r6-main"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		response = map[string]any{"ref": "refs/heads/main", "object": map[string]string{"type": "commit", "sha": r6Commit}}
	case repo + "/git/commits/" + r6Commit:
		response = map[string]any{"sha": r6Commit, "tree": map[string]string{"sha": r6Tree}}
	case repo + "/git/trees/" + r6Tree:
		response = map[string]any{"sha": r6Tree, "tree": g.tree}
	default:
		id, matched := strings.CutPrefix(r.URL.Path, repo+"/git/blobs/")
		data, exists := g.blobs[id]
		if !matched || !exists {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		response = map[string]any{"sha": id, "size": len(data), "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(data))}
	}
	r6GitResponse(w, http.StatusOK, response)
}

func r6GitResponse(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// TestR6GitHubPeer serves the stand-in only inside its private lab container.
func TestR6GitHubPeer(t *testing.T) {
	if os.Getenv("CODENAME_E2E_R6_GITHUB_PEER") != "1" {
		t.Skip("GitHub peer for the isolated R6 lab")
	}
	raw, err := os.ReadFile("/peer/app-public.pem")
	require(t, err)
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("GitHub App public key missing")
	}
	key, err := x509.ParsePKCS1PublicKey(block.Bytes)
	require(t, err)
	dockerfile := r6Dockerfile
	if os.Getenv("CODENAME_E2E_R6_SLOW_BUILD") == "1" {
		dockerfile = strings.Replace(dockerfile, "EXPOSE 8080", "RUN [\"/bin/busybox\", \"sleep\", \"20\"]\nEXPOSE 8080", 1)
	}
	files := map[string]string{"Dockerfile": dockerfile, "hello.txt": r6BuildInput}
	for _, name := range []string{"shell.tar.gz", "loader.tar.gz"} {
		raw, err := os.ReadFile(filepath.Join("/peer", name))
		require(t, err)
		files[name] = string(raw)
	}
	server := &http.Server{Addr: ":443", Handler: newR6GitHub(key, files), ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second,
		MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	require(t, server.ListenAndServeTLS("/peer/server.pem", "/peer/server-key.pem"))
}
