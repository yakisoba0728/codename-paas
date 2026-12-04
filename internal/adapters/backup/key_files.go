package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"strconv"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const maxKeyFile = 2 << 20

// KeyFiles is the entire backup allowance for installation secret keys.
type KeyFiles struct {
	Wrapped           []byte `json:"wrapped"`
	Recipients        []byte `json:"recipients"`
	CheckpointSigning []byte `json:"checkpoint_signing,omitempty"`
}

type KeyFileSource func(context.Context) (KeyFiles, error)
type KeyFileTarget func(context.Context, KeyFiles) error

func (files KeyFiles) valid() bool {
	return len(files.CheckpointSigning) <= maxKeyFile && len(files.Wrapped) > 0 && len(files.Wrapped) <= maxKeyFile && json.Valid(files.Wrapped) &&
		len(files.Recipients) > 0 && len(files.Recipients) <= maxKeyFile && json.Valid(files.Recipients)
}

type KeyFileManifest struct {
	Digest work.Digest
	Size   int
}

func keyFilesPath(digest work.Digest, part int) string {
	return "archives/" + digest.String() + "/key-files/" + strconv.Itoa(part)
}

func (a *Archive) putKeyFiles(ctx context.Context, m Manifest, raw []byte) error {
	for index, offset := 0, 0; offset < len(raw); index++ {
		end := min(offset+ObjectSize, len(raw))
		if err := a.objects.Put(ctx, keyFilesPath(m.Digest, index), raw[offset:end]); err != nil {
			return err
		}
		offset = end
	}
	return nil
}

func (a *Archive) downloadKeyFiles(ctx context.Context, m Manifest) ([]byte, error) {
	if m.KeyFiles.Size <= 0 || m.KeyFiles.Size > 8*maxKeyFile {
		return nil, ErrIntegrity
	}
	raw := make([]byte, 0, m.KeyFiles.Size)
	for index := 0; len(raw) < m.KeyFiles.Size; index++ {
		part, err := a.readObject(ctx, keyFilesPath(m.Digest, index))
		if err != nil {
			return nil, err
		}
		if len(part) != min(ObjectSize, m.KeyFiles.Size-len(raw)) {
			return nil, ErrIntegrity
		}
		raw = append(raw, part...)
	}
	if work.Digest(sha256.Sum256(raw)) != m.KeyFiles.Digest {
		return nil, ErrIntegrity
	}
	return raw, nil
}

type checkpointSigningSnapshot struct{}

func CheckpointSigningSnapshot(ctx context.Context) *ports.BackupCheckpointKey {
	ref, _ := ctx.Value(checkpointSigningSnapshot{}).(*ports.BackupCheckpointKey)
	return ref
}

func sealKeyFiles(ctx context.Context, source KeyFileSource, recipient age.Recipient, delegated *ports.BackupCheckpointKey) ([]byte, error) {
	files, err := source(context.WithValue(ctx, checkpointSigningSnapshot{}, delegated))
	if err != nil {
		return nil, err
	}
	if !files.valid() || (delegated != nil) != (len(files.CheckpointSigning) != 0) {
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
	raw, err := a.downloadKeyFiles(ctx, m)
	if err != nil {
		return files, err
	}
	reader, err := age.Decrypt(bytes.NewReader(raw), identity)
	if err != nil {
		return files, ErrIntegrity
	}
	body, err := io.ReadAll(io.LimitReader(reader, 8*maxKeyFile))
	defer clear(body)
	if err != nil || json.Unmarshal(body, &files) != nil || !files.valid() {
		return KeyFiles{}, ErrIntegrity
	}
	return files, nil
}
