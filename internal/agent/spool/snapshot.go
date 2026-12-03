package spool

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/codename-dev/codename/internal/platform/id"
	"github.com/codename-dev/codename/internal/platform/redact"
	"github.com/codename-dev/codename/internal/platform/work"
)

const (
	snapshotFile = "spool"
	stageFile    = "spool.tmp"
	format       = "CNSPOOL1"
)

type header struct {
	Format [len(format)]byte
	Scope  Scope
	Epoch  work.ID
	Ack    uint64
	Floor  uint64
	Next   uint64
}

func (h header) accepts(c Cursor) bool {
	return c.Epoch == h.Epoch && c.NextOffset <= h.Next
}

type snapshot struct {
	header header
	lines  [][]byte
	bytes  int
}

func (s *snapshot) trimOne() {
	s.bytes -= len(s.lines[0])
	s.lines = s.lines[1:]
	s.header.Floor++
}

func (s snapshot) cursor(position uint64) Cursor {
	return Cursor{Epoch: s.header.Epoch, NextOffset: position}
}

// Open requires a private directory dedicated to this source. The budget
// includes both the current snapshot and the staging file during a commit.
func Open(directory string, scope Scope, maxBytes int, redactor redact.Redactor) (*Spool, error) {
	return open(directory, scope, maxBytes, redactor, work.ID{})
}

// OpenEpoch uses the source's provisioned epoch and refuses an existing spool from another source.
func OpenEpoch(directory string, scope Scope, maxBytes int, redactor redact.Redactor, epoch work.ID) (*Spool, error) {
	if epoch == (work.ID{}) {
		return nil, ErrConfig
	}
	return open(directory, scope, maxBytes, redactor, epoch)
}

func open(directory string, scope Scope, maxBytes int, redactor redact.Redactor, epoch work.ID) (*Spool, error) {
	if !filepath.IsAbs(directory) || !scope.valid() || maxBytes < MinBytes || maxBytes > MaxBytes {
		return nil, ErrConfig
	}
	root, dir, err := openDirectory(directory)
	if err != nil {
		return nil, err
	}
	s := &Spool{root: root, dir: dir, redactor: redactor, scope: scope, capacity: maxBytes/2 - binary.Size(header{})}
	if err := syncParent(directory); err != nil {
		return nil, errors.Join(ErrStorage, err, s.Close())
	}
	if err := s.restore(scope, epoch); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func openDirectory(path string) (*os.Root, *os.File, error) {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, nil, errors.Join(ErrStorage, err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, nil, errors.Join(ErrStorage, err)
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, nil, errors.Join(ErrStorage, err, root.Close())
	}
	if err := lockDirectory(dir); err != nil {
		return nil, nil, errors.Join(err, dir.Close(), root.Close())
	}
	return root, dir, nil
}

func syncParent(path string) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return errors.Join(err, root.Close())
	}
	return errors.Join(dir.Sync(), dir.Close(), root.Close())
}

func lockDirectory(dir *os.File) error {
	info, err := dir.Stat()
	if err != nil {
		return errors.Join(ErrStorage, err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return ErrConfig
	}
	// Closing the directory descriptor releases the lock after a process crash.
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.Join(ErrStorage, err)
	}
	return nil
}

func (s *Spool) restore(scope Scope, epoch work.ID) error {
	if err := s.root.Remove(stageFile); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return errors.Join(ErrStorage, err)
	}
	saved, err := s.load()
	switch {
	case err == nil:
		if saved.header.Scope != scope || (epoch != (work.ID{}) && saved.header.Epoch != epoch) {
			return ErrConfig
		}
		s.current = saved
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return errors.Join(ErrStorage, err)
	}
	if epoch == (work.ID{}) {
		epoch, err = (id.Random{}).New()
		if err != nil {
			return errors.Join(ErrStorage, err)
		}
	}
	return s.commit(snapshot{header: header{Format: [len(format)]byte([]byte(format)), Scope: scope, Epoch: epoch}})
}

func (s *Spool) load() (snapshot, error) {
	info, err := s.root.Lstat(snapshotFile)
	if err != nil {
		return snapshot{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() > int64(s.capacity+binary.Size(header{})) {
		return snapshot{}, ErrStorage
	}
	file, err := s.root.Open(snapshotFile)
	if err != nil {
		return snapshot{}, err
	}
	saved, err := readSnapshot(file, s.capacity)
	return saved, errors.Join(err, file.Close())
}

func readSnapshot(reader io.Reader, capacity int) (snapshot, error) {
	var saved snapshot
	h := &saved.header
	if err := binary.Read(reader, binary.BigEndian, h); err != nil || string(h.Format[:]) != format ||
		h.Epoch == (work.ID{}) || h.Ack > h.Floor || h.Floor > h.Next || h.Next > math.MaxInt64 {
		return snapshot{}, ErrStorage
	}
	lines := bufio.NewReaderSize(reader, maxLine)
	for offset := h.Floor; offset < h.Next; offset++ {
		line, err := lines.ReadSlice('\n')
		saved.bytes += len(line)
		if err != nil || saved.bytes > capacity || !validLine(line, offset) {
			return snapshot{}, ErrStorage
		}
		saved.lines = append(saved.lines, slices.Clone(line))
	}
	if _, err := lines.ReadByte(); !errors.Is(err, io.EOF) {
		return snapshot{}, ErrStorage
	}
	return saved, nil
}

func validLine(line []byte, offset uint64) bool {
	var entry Entry
	return json.Unmarshal(line, &entry) == nil && entry.Offset == offset &&
		!entry.At.IsZero() && len(entry.Text) <= maxTextBytes
}

func (s *Spool) commit(next snapshot) error {
	if err := s.stage(next); err != nil {
		return errors.Join(ErrStorage, err)
	}
	if err := s.root.Rename(stageFile, snapshotFile); err != nil {
		return errors.Join(ErrStorage, err)
	}
	if err := s.dir.Sync(); err != nil {
		s.failed = true
		return errors.Join(ErrStorage, err)
	}
	// Release references to rotated entries after the new snapshot is durable.
	if next.header.Floor != s.current.header.Floor {
		next.lines = slices.Clone(next.lines)
	}
	s.current = next
	return nil
}

func (s *Spool) stage(next snapshot) error {
	file, err := s.root.OpenFile(stageFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		if err := s.root.Remove(stageFile); err != nil {
			return err
		}
		file, err = s.root.OpenFile(stageFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	if err != nil {
		return err
	}
	return errors.Join(writeSnapshot(file, next), file.Close())
}

func writeSnapshot(file *os.File, next snapshot) error {
	writer := bufio.NewWriterSize(file, maxLine)
	if err := binary.Write(writer, binary.BigEndian, next.header); err != nil {
		return err
	}
	for _, line := range next.lines {
		if _, err := writer.Write(line); err != nil {
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	return file.Sync()
}
