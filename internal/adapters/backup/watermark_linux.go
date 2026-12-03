package backup

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"

	"github.com/codename-dev/codename/internal/platform/validate"
)

const maxWatermarkSize = 4 << 20

var ErrWatermark = errors.New("invalid local recovery watermark")

type LocalWatermarks struct{ dir string }

func NewLocalWatermarks(dir string) (*LocalWatermarks, error) {
	if !privateDirectory(dir) {
		return nil, ErrWatermark
	}
	return &LocalWatermarks{dir: dir}, nil
}

func (l *LocalWatermarks) Read(ctx context.Context, key string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := l.root(key)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return readWatermark(root, key)
}

func (l *LocalWatermarks) Update(ctx context.Context, key string, merge func([]byte) ([]byte, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := l.root(key)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	lock, err := root.OpenFile(key+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	old, err := readWatermark(root, key)
	if err != nil {
		return err
	}
	next, err := merge(old)
	if err != nil {
		return err
	}
	return replaceWatermark(root, key, next)
}

func (l *LocalWatermarks) root(key string) (*os.Root, error) {
	if !keyPart.MatchString(key) || !privateDirectory(l.dir) {
		return nil, ErrWatermark
	}
	return os.OpenRoot(l.dir)
}

func readWatermark(root *os.Root, key string) ([]byte, error) {
	file, info, err := validate.OpenRegular(root, key)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if errors.Is(err, os.ErrInvalid) {
		return nil, ErrWatermark
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	if info.Mode().Perm() != 0o600 {
		return nil, ErrWatermark
	}
	data, err := io.ReadAll(io.LimitReader(file, maxWatermarkSize+1))
	if err != nil || len(data) == 0 || len(data) > maxWatermarkSize {
		return nil, ErrWatermark
	}
	return data, nil
}

func replaceWatermark(root *os.Root, key string, data []byte) error {
	if len(data) == 0 || len(data) > maxWatermarkSize {
		return ErrWatermark
	}
	tmp := "watermark-" + rand.Text()
	file, err := root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := root.Rename(tmp, key); err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
