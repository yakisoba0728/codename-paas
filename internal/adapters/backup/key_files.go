package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/work"
)

const maxKeyFile = 2 << 20

// KeyFiles is the entire backup allowance for installation secret keys.
type KeyFiles struct {
	Wrapped    []byte `json:"wrapped"`
	Recipients []byte `json:"recipients"`
}

type KeyFileSource func(context.Context) (KeyFiles, error)
type KeyFileTarget func(context.Context, KeyFiles) error

func (files KeyFiles) valid() bool {
	return len(files.Wrapped) > 0 && len(files.Wrapped) <= maxKeyFile && json.Valid(files.Wrapped) &&
		len(files.Recipients) > 0 && len(files.Recipients) <= maxKeyFile && json.Valid(files.Recipients)
}

func keyFilesPath(digest work.Digest) string { return "archives/" + digest.String() + "/key-files" }

func sealKeyFiles(ctx context.Context, source KeyFileSource, recipient age.Recipient) ([]byte, error) {
	files, err := source(ctx)
	if err != nil {
		return nil, err
	}
	if !files.valid() {
		return nil, ErrManifest
	}
	var out bytes.Buffer
	writer, err := age.Encrypt(&out, recipient)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(writer).Encode(files); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func (a *Archive) openKeyFiles(ctx context.Context, m Manifest, identity age.Identity) (KeyFiles, error) {
	var files KeyFiles
	if m.KeyFiles == nil {
		return files, nil
	}
	raw, err := a.objects.Get(ctx, keyFilesPath(m.Digest))
	if err != nil || work.Digest(sha256.Sum256(raw)) != *m.KeyFiles {
		return files, ErrIntegrity
	}
	reader, err := age.Decrypt(bytes.NewReader(raw), identity)
	if err != nil {
		return files, ErrIntegrity
	}
	body, err := io.ReadAll(io.LimitReader(reader, 6*maxKeyFile))
	defer clear(body)
	if err != nil || json.Unmarshal(body, &files) != nil || !files.valid() {
		return KeyFiles{}, ErrIntegrity
	}
	return files, nil
}
