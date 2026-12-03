package buildkit

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/codename-dev/codename/internal/ports/runtime"
)

const manifestType = "application/vnd.oci.image.manifest.v1+json"

var ErrArchive = errors.New("invalid BuildKit OCI export")

type descriptor struct {
	MediaType string
	Digest    string
	Size      int64
}

func archiveDigest(ctx context.Context, dir string) (runtime.Digest, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return runtime.Digest{}, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(outputName)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxArchive {
		return runtime.Digest{}, ErrArchive
	}
	file, err := root.Open(outputName)
	if err != nil {
		return runtime.Digest{}, err
	}
	defer func() { _ = file.Close() }()

	var index struct {
		SchemaVersion int
		Manifests     []descriptor
	}
	if err := archiveEntry(ctx, file, "index.json", func(body io.Reader, size int64) error {
		if size > 1<<20 {
			return ErrArchive
		}
		raw, err := io.ReadAll(body)
		if err != nil || json.Unmarshal(raw, &index) != nil {
			return ErrArchive
		}
		return nil
	}); err != nil {
		return runtime.Digest{}, err
	}
	if index.SchemaVersion != 2 || len(index.Manifests) != 1 {
		return runtime.Digest{}, ErrArchive
	}
	desc := index.Manifests[0]
	digest, err := parseDescriptor(desc)
	if err != nil {
		return runtime.Digest{}, err
	}
	err = archiveEntry(ctx, file, blobPath(digest), func(body io.Reader, size int64) error {
		if size != desc.Size {
			return ErrArchive
		}
		hash := sha256.New()
		if _, err := io.Copy(hash, body); err != nil {
			return err
		}
		if runtime.Digest(hash.Sum(nil)) != digest {
			return ErrArchive
		}
		return nil
	})
	if err != nil {
		return runtime.Digest{}, err
	}
	return digest, nil
}

func parseDescriptor(desc descriptor) (runtime.Digest, error) {
	var digest runtime.Digest
	raw, ok := strings.CutPrefix(desc.Digest, "sha256:")
	if !ok || len(raw) != sha256.Size*2 || raw != strings.ToLower(raw) ||
		desc.MediaType != manifestType || desc.Size <= 0 || desc.Size > 1<<20 {
		return digest, ErrArchive
	}
	if _, err := hex.Decode(digest[:], []byte(raw)); err != nil {
		return runtime.Digest{}, ErrArchive
	}
	return digest, nil
}

func archiveEntry(ctx context.Context, file *os.File, name string, visit func(io.Reader, int64) error) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	reader := tar.NewReader(contextReader{ctx: ctx, reader: file})
	found := false
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) && found {
			return nil
		}
		if err != nil {
			return errors.Join(ErrArchive, err)
		}
		if header.Name != name {
			continue
		}
		if found || header.Typeflag != tar.TypeReg {
			return ErrArchive
		}
		if err := visit(reader, header.Size); err != nil {
			return err
		}
		found = true
	}
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader contextReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}
