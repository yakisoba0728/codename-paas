package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalWatermarkAtomicUpdate(t *testing.T) {
	dir := privateDir(t)
	files, err := NewLocalWatermarks(dir)
	must(t, err)
	ctx := t.Context()
	value, err := files.Read(ctx, "api")
	must(t, err)
	if value != nil {
		t.Fatal("new watermark exists")
	}
	must(t, files.Update(ctx, "api", func([]byte) ([]byte, error) { return []byte("head"), nil }))
	refused := errors.New("merge refused")
	requireError(t, files.Update(ctx, "api", func([]byte) ([]byte, error) { return nil, refused }), refused)
	requireError(t, files.Update(ctx, "api", func([]byte) ([]byte, error) { return nil, nil }), ErrWatermark)
	reopened, err := NewLocalWatermarks(dir)
	must(t, err)
	value, err = reopened.Read(ctx, "api")
	must(t, err)
	if !bytes.Equal(value, []byte("head")) {
		t.Fatal("failed updates changed the durable watermark")
	}

	must(t, os.Symlink("api", filepath.Join(dir, "linked")))
	if _, err := files.Read(ctx, "linked"); err == nil {
		t.Fatal("watermark followed a relative link")
	}
	_, err = files.Read(ctx, "../api")
	requireError(t, err, ErrWatermark)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = files.Read(cancelled, "api")
	requireError(t, err, context.Canceled)
	requireError(t, files.Update(cancelled, "api", nil), context.Canceled)

	must(t, os.WriteFile(filepath.Join(dir, "bad"), nil, 0o644))
	_, err = files.Read(ctx, "bad")
	requireError(t, err, ErrWatermark)
	_, err = NewLocalWatermarks(filepath.Join(dir, "bad"))
	requireError(t, err, ErrWatermark)
}
