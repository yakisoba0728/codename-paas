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
	"path/filepath"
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

func checkArchiveSize(root *os.Root, outputMax int64) error {
	info, err := root.Lstat(outputName)
	if err != nil || !info.Mode().IsRegular() {
		return ErrArchive
	}
	if info.Size() > outputMax {
		return errors.Join(ErrArchive, buildLimit("output"))
	}
	return nil
}

func archiveDigest(ctx context.Context, dir string, outputMax int64) (runtime.Digest, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return runtime.Digest{}, err
	}
	defer func() { _ = root.Close() }()
	if err := checkArchiveSize(root, outputMax); err != nil {
		return runtime.Digest{}, err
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

// WithOCI provides the validated export manifest and bounded blob readers while
// the archive is open. Readers are valid only during consume.
func (a Artifact) WithOCI(ctx context.Context, consume func([]byte, func(runtime.Digest, int64) (io.Reader, error)) error) error {
	if consume == nil || a.Digest == (runtime.Digest{}) {
		return ErrInput
	}
	root, err := os.OpenRoot(filepath.Dir(a.Path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(filepath.Base(a.Path))
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxArchive {
		return ErrArchive
	}
	blobs, err := indexOCIBlobs(ctx, file, info.Size())
	if err != nil {
		return err
	}
	open := func(digest runtime.Digest, size int64) (io.Reader, error) {
		blob, found := blobs[blobPath(digest)]
		if !found || (size >= 0 && blob.size != size) {
			return nil, ErrArchive
		}
		return contextReader{ctx: ctx, reader: io.NewSectionReader(file, blob.offset, blob.size)}, nil
	}
	entry, ok := blobs[blobPath(a.Digest)]
	if !ok || entry.size <= 0 || entry.size > 1<<20 {
		return ErrArchive
	}
	body, err := open(a.Digest, entry.size)
	if err != nil {
		return err
	}
	manifest, err := io.ReadAll(body)
	if err != nil || sha256.Sum256(manifest) != a.Digest {
		return ErrArchive
	}
	return consume(manifest, open)
}

type archiveBlob struct{ offset, size int64 }

func indexOCIBlobs(ctx context.Context, file *os.File, length int64) (map[string]archiveBlob, error) {
	blobs := make(map[string]archiveBlob)
	reader := tar.NewReader(file)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return blobs, nil
		}
		if err != nil {
			return nil, errors.Join(ErrArchive, err)
		}
		if header.Name == "blobs/sha256/" || !strings.HasPrefix(header.Name, "blobs/sha256/") {
			continue
		}
		offset, err := file.Seek(0, io.SeekCurrent)
		_, duplicate := blobs[header.Name]
		if err != nil || duplicate || header.Typeflag != tar.TypeReg || header.Size < 0 ||
			header.Size > length-offset || len(blobs) >= 256 {
			return nil, ErrArchive
		}
		blobs[header.Name] = archiveBlob{offset: offset, size: header.Size}
	}
}
