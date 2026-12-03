//go:build linux && integration

package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"debug/elf"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/codename-dev/codename/internal/adapters/buildkit"
)

const r6Reply = `#!/bin/busybox sh
while IFS= read -r line; do
    [ "$line" = "$(printf '\r')" ] && break
done
printf 'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n'
exec /bin/busybox cat /hello.txt
`

// stageRuntimeFiles gives the Git fixture a small offline web service. Its executable and loader come from the
// already pinned Alpine-based DinD image. Each local archive fits within GitHub checkout's per-blob limit.
func (r *r6Lab) stageRuntimeFiles(ctx context.Context, dir string) {
	r.t.Helper()
	ref := r.startContainer(ctx, "runtime-image", netip.Addr{}, &container.Config{
		Image: buildkit.NetworkImage, Entrypoint: []string{"/bin/sleep"}, Cmd: []string{"infinity"},
	}, &container.HostConfig{ReadonlyRootfs: true})
	shell := r.readRuntimeFile(ctx, ref, "/bin/busybox")
	loaderPath := r6Loader(r.t, shell)
	loader := r.readRuntimeFile(ctx, ref, loaderPath)
	writeR6Archive(r.t, filepath.Join(dir, "shell.tar.gz"),
		r6File{name: "bin/busybox", data: shell}, r6File{name: "reply", data: []byte(r6Reply)})
	writeR6Archive(r.t, filepath.Join(dir, "loader.tar.gz"),
		r6File{name: strings.TrimPrefix(loaderPath, "/"), data: loader})
}

func (r *r6Lab) readRuntimeFile(ctx context.Context, ref, filename string) []byte {
	r.t.Helper()
	file, err := r.docker.CopyFromContainer(ctx, ref, client.CopyFromContainerOptions{SourcePath: filename})
	require(r.t, err)
	defer file.Content.Close()
	archive := tar.NewReader(file.Content)
	info, err := archive.Next()
	require(r.t, err)
	if info.Typeflag != tar.TypeReg || path.Base(filename) != info.Name || info.Size > 2<<20 {
		r.t.Fatal("unexpected file in the pinned runtime fixture")
	}
	data, err := io.ReadAll(archive)
	require(r.t, err)
	return data
}

func r6Loader(t *testing.T, binary []byte) string {
	t.Helper()
	file, err := elf.NewFile(bytes.NewReader(binary))
	require(t, err)
	defer file.Close()
	for _, prog := range file.Progs {
		if prog.Type == elf.PT_INTERP {
			data, err := io.ReadAll(io.LimitReader(prog.Open(), 256))
			require(t, err)
			loader := strings.TrimRight(string(data), "\x00")
			if !strings.HasPrefix(loader, "/lib/ld-musl-") || loader != path.Clean(loader) || path.Dir(loader) != "/lib" {
				t.Fatal("unexpected interpreter in the pinned runtime fixture")
			}
			return loader
		}
	}
	t.Fatal("the pinned runtime fixture has no interpreter")
	return ""
}

type r6File struct {
	name string
	data []byte
}

func writeR6Archive(t *testing.T, filename string, files ...r6File) {
	t.Helper()
	var compressed bytes.Buffer
	gz, err := gzip.NewWriterLevel(&compressed, gzip.BestCompression)
	require(t, err)
	tarWriter := tar.NewWriter(gz)
	for _, file := range files {
		require(t, tarWriter.WriteHeader(&tar.Header{Name: file.name, Mode: 0o755, Size: int64(len(file.data))}))
		_, err := tarWriter.Write(file.data)
		require(t, err)
	}
	require(t, tarWriter.Close())
	require(t, gz.Close())
	if compressed.Len() > 512<<10 {
		t.Fatal("runtime fixture archive exceeds the Git blob limit")
	}
	require(t, os.WriteFile(filename, compressed.Bytes(), 0o600))
}
