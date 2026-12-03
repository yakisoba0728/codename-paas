package buildkit

import (
	"archive/tar"
	"bytes"
	"maps"
	"regexp"
	"slices"

	"github.com/codename-dev/codename/internal/platform/secretvalue"
)

const maxSecrets = 32
const maxSecretBytes = 512 << 10

var secretID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func packSecrets(input map[string]secretvalue.Value) ([]byte, []string, error) {
	if len(input) == 0 {
		return nil, nil, nil
	}
	if len(input) > maxSecrets {
		return nil, nil, ErrInput
	}
	ids := slices.Sorted(maps.Keys(input))
	// Preallocate so buffer growth cannot leave earlier plaintext copies behind.
	buffer := bytes.NewBuffer(make([]byte, 0, maxSecretBytes+len(ids)*1024+1024))
	archive := tar.NewWriter(buffer)
	budget := maxSecretBytes
	for _, id := range ids {
		if !secretID.MatchString(id) {
			clear(buffer.Bytes())
			return nil, nil, ErrInput
		}
		err := input[id].Reveal(func(value []byte) error {
			budget -= len(value)
			if budget < 0 {
				return ErrInput
			}
			if err := archive.WriteHeader(&tar.Header{Name: id, Mode: 0o400, Size: int64(len(value)), Uid: 1000, Gid: 1000}); err != nil {
				return err
			}
			_, err := archive.Write(value)
			return err
		})
		if err != nil {
			clear(buffer.Bytes())
			return nil, nil, ErrInput
		}
	}
	if err := archive.Close(); err != nil {
		clear(buffer.Bytes())
		return nil, nil, err
	}
	return buffer.Bytes(), ids, nil
}
