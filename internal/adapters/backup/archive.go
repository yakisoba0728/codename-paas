package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"time"

	"filippo.io/age"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

var (
	ErrManifest    = errors.New("invalid backup manifest")
	ErrIntegrity   = errors.New("backup integrity check failed")
	ErrObjectRead  = errors.New("backup object could not be read")
	ErrArchiveSize = errors.New("backup archive exceeded configured size")
)

const manifestPurpose = "codename/cp-backup-manifest/1\x00"

type Manifest struct {
	Installation    work.ID
	Organization    *work.ID    `json:",omitempty"`
	EncryptedDigest work.Digest `json:"-"`
	CreatedAt       time.Time
	Size            int64
	Digest          work.Digest
	Signature       []byte
	KeyFiles        *KeyFileManifest              `json:",omitempty"`
	Database        *ports.BackupDatabaseEvidence `json:",omitempty"`
}

func (m Manifest) signingInput() []byte {
	m.Signature = nil
	m.CreatedAt = m.CreatedAt.UTC()
	encoded, _ := json.Marshal(m)
	return append([]byte(manifestPurpose), encoded...)
}

type Objects interface {
	Put(context.Context, string, []byte) error
	Get(context.Context, string) ([]byte, error)
}

type DumpSource interface {
	Dump(context.Context, io.Writer) error
}
type RestoreTarget interface {
	Restore(context.Context, io.Reader) error
}

type Archive struct {
	objects Objects
	dir     string
	maxSize int64
}

func NewArchive(objects Objects, dir string, maxSize int64) (*Archive, error) {
	if objects == nil || maxSize <= 0 {
		return nil, ErrManifest
	}
	if err := checkPrivateDirectory(dir); err != nil {
		return nil, errors.Join(ErrManifest, err)
	}
	return &Archive{objects: objects, dir: dir, maxSize: maxSize}, nil
}

func (a *Archive) Create(ctx context.Context, source DumpSource, installation work.ID, at time.Time,
	recipientKey string, sign func([]byte) ([]byte, error)) (Manifest, error) {
	return a.create(ctx, source, installation, nil, at, recipientKey, sign, nil)
}

func (a *Archive) CreateForOrganization(ctx context.Context, source DumpSource, installation, organization work.ID, at time.Time,
	recipientKey string, sign func([]byte) ([]byte, error)) (Manifest, error) {
	if organization == (work.ID{}) {
		return Manifest{}, ErrManifest
	}
	return a.create(ctx, source, installation, &organization, at, recipientKey, sign, nil)
}

// CreateWithKeyFiles captures the two metadata files only after the database dump finishes.
func (a *Archive) CreateWithKeyFiles(ctx context.Context, source DumpSource, installation work.ID, at time.Time,
	recipientKey string, sign func([]byte) ([]byte, error), keys KeyFileSource) (Manifest, error) {
	if keys == nil {
		return Manifest{}, ErrManifest
	}
	return a.create(ctx, source, installation, nil, at, recipientKey, sign, keys)
}

// CreateForOrganizationWithKeyFiles includes installation key metadata in the organization's CP backup.
func (a *Archive) CreateForOrganizationWithKeyFiles(ctx context.Context, source DumpSource, installation, organization work.ID, at time.Time,
	recipientKey string, sign func([]byte) ([]byte, error), keys KeyFileSource) (Manifest, error) {
	if organization == (work.ID{}) || keys == nil {
		return Manifest{}, ErrManifest
	}
	return a.create(ctx, source, installation, &organization, at, recipientKey, sign, keys)
}

func (a *Archive) create(ctx context.Context, source DumpSource, installation work.ID, organization *work.ID, at time.Time,
	recipientKey string, sign func([]byte) ([]byte, error), keys KeyFileSource) (Manifest, error) {
	m := Manifest{Installation: installation, Organization: organization, CreatedAt: at.UTC()}
	recipient, err := age.ParseHybridRecipient(recipientKey)
	if source == nil || err != nil || sign == nil || installation == (work.ID{}) || !validTime(at) {
		return Manifest{}, ErrManifest
	}
	file, err := os.CreateTemp(a.dir, "archive-")
	if err != nil {
		return Manifest{}, err
	}
	defer discard(file)
	digest := sha256.New()
	bounded := &sizeWriter{dst: io.MultiWriter(file, digest), remaining: a.maxSize}
	m.Database, err = encryptDump(ctx, source, recipient, bounded)
	if err != nil {
		return Manifest{}, err
	}
	m.Size = a.maxSize - bounded.remaining
	digest.Sum(m.Digest[:0])
	keyMember, err := archiveKeyMember(ctx, &m, recipient, keys)
	if err != nil {
		return Manifest{}, err
	}
	if m.Signature, err = sign(m.signingInput()); err != nil || len(m.Signature) != ed25519.SignatureSize {
		return Manifest{}, ErrManifest
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return Manifest{}, err
	}
	if err := a.transfer(ctx, m, func(key string, size int) error {
		part := make([]byte, size)
		if _, err := io.ReadFull(file, part); err != nil {
			return err
		}
		return a.objects.Put(ctx, key, part)
	}); err != nil {
		return Manifest{}, err
	}
	if m.KeyFiles != nil {
		if err := a.putKeyFiles(ctx, m, keyMember); err != nil {
			return Manifest{}, err
		}
	}
	encoded, err := sealManifest(m, recipient)
	if err != nil {
		return Manifest{}, err
	}
	m.EncryptedDigest = sha256.Sum256(encoded)
	if err := a.objects.Put(ctx, manifestKey(m.Digest), encoded); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

func archiveKeyMember(ctx context.Context, m *Manifest, recipient age.Recipient, keys KeyFileSource) ([]byte, error) {
	var delegated *ports.BackupCheckpointKey
	if m.Database != nil {
		delegated = m.Database.CheckpointSigning
		m.Database.CheckpointSigning = nil
	}
	if delegated != nil && (keys == nil || delegated.Installation != m.Installation) {
		return nil, ErrManifest
	}
	if keys == nil {
		return nil, nil
	}
	member, err := sealKeyFiles(ctx, keys, recipient, delegated)
	if err != nil {
		return nil, err
	}
	m.KeyFiles = &KeyFileManifest{Digest: sha256.Sum256(member), Size: len(member)}
	return member, nil
}

func sealManifest(m Manifest, recipient age.Recipient) ([]byte, error) {
	var buf bytes.Buffer
	writer, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return nil, err
	}
	if err := json.NewEncoder(writer).Encode(m); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func manifestKey(digest work.Digest) string { return "archives/" + digest.String() + "/manifest" }

func GenerateRecoveryKey() (string, secretvalue.Value, error) {
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		return "", secretvalue.Value{}, err
	}
	raw := []byte(key.String())
	defer clear(raw)
	return key.Recipient().String(), secretvalue.New(raw), nil
}

func recoveryIdentity(key secretvalue.Value) (identity *age.HybridIdentity, err error) {
	err = key.Reveal(func(raw []byte) error {
		key, err := age.ParseHybridIdentity(string(raw))
		if err == nil {
			identity = key
		}
		return err
	})
	if err != nil {
		return nil, ErrIntegrity
	}
	return identity, nil
}

// LoadManifest locates the encrypted manifest using the artifact digest from the backup catalog.
func (a *Archive) LoadManifest(ctx context.Context, digest work.Digest, installation work.ID,
	key ed25519.PublicKey, recoveryKey secretvalue.Value) (Manifest, error) {
	identity, err := recoveryIdentity(recoveryKey)
	if err != nil {
		return Manifest{}, err
	}
	encoded, err := a.readObject(ctx, manifestKey(digest))
	if err != nil {
		return Manifest{}, err
	}
	plain, err := age.Decrypt(bytes.NewReader(encoded), identity)
	if err != nil {
		return Manifest{}, ErrIntegrity
	}
	raw, err := io.ReadAll(io.LimitReader(plain, 4097))
	defer clear(raw)
	var m Manifest
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &m) != nil || m.Digest != digest || !a.validManifest(m, installation, key) {
		return Manifest{}, ErrManifest
	}
	m.EncryptedDigest = sha256.Sum256(encoded)
	return m, nil
}

func encryptDump(ctx context.Context, source DumpSource, recipient age.Recipient, out io.Writer) (*ports.BackupDatabaseEvidence, error) {
	writer, err := age.Encrypt(out, recipient)
	if err != nil {
		return nil, err
	}
	var evidence *ports.BackupDatabaseEvidence
	if withEvidence, ok := source.(interface {
		DumpWithEvidence(context.Context, io.Writer) (*ports.BackupDatabaseEvidence, error)
	}); ok {
		evidence, err = withEvidence.DumpWithEvidence(ctx, writer)
	} else {
		err = source.Dump(ctx, writer)
	}
	if err != nil {
		return nil, err
	}
	return evidence, writer.Close()
}

func (a *Archive) Verify(ctx context.Context, m Manifest, installation work.ID, key ed25519.PublicKey, recoveryKey secretvalue.Value) error {
	return a.open(ctx, m, installation, key, recoveryKey, nil, nil)
}

func (a *Archive) Restore(ctx context.Context, m Manifest, installation work.ID, key ed25519.PublicKey,
	recoveryKey secretvalue.Value, target RestoreTarget) error {
	if target == nil {
		return ErrManifest
	}
	return a.open(ctx, m, installation, key, recoveryKey, target, nil)
}

// VerifiedKeyFiles returns the metadata from a signed and hash-verified archive.
func (a *Archive) VerifiedKeyFiles(ctx context.Context, m Manifest, installation work.ID, key ed25519.PublicKey,
	recoveryKey secretvalue.Value,
) (KeyFiles, error) {
	if !a.validManifest(m, installation, key) || m.KeyFiles == nil {
		return KeyFiles{}, ErrManifest
	}
	identity, err := recoveryIdentity(recoveryKey)
	if err != nil {
		return KeyFiles{}, err
	}
	return a.openKeyFiles(ctx, m, identity)
}

// RestoreWithKeyFiles restores the two encrypted metadata files with the dump.
func (a *Archive) RestoreWithKeyFiles(ctx context.Context, m Manifest, installation work.ID, key ed25519.PublicKey,
	recoveryKey secretvalue.Value, target RestoreTarget, keys KeyFileTarget) error {
	if target == nil || keys == nil || m.KeyFiles == nil {
		return ErrManifest
	}
	return a.open(ctx, m, installation, key, recoveryKey, target, keys)
}

func (a *Archive) open(ctx context.Context, m Manifest, installation work.ID, key ed25519.PublicKey,
	recoveryKey secretvalue.Value, target RestoreTarget, keys KeyFileTarget) error {
	if !a.validManifest(m, installation, key) {
		return ErrManifest
	}
	identity, err := recoveryIdentity(recoveryKey)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(a.dir, "archive-")
	if err != nil {
		return err
	}
	defer discard(file)
	if err := a.download(ctx, m, file); err != nil {
		return err
	}
	plain, err := decryptFile(file, identity)
	if err != nil {
		return err
	}
	if err := authenticateArchive(plain); err != nil {
		return err
	}
	keyFiles, err := a.openKeyFiles(ctx, m, identity)
	if err != nil {
		return err
	}
	if m.KeyFiles != nil && target != nil && keys == nil {
		return ErrManifest
	}
	if target == nil {
		return nil
	}
	// Authenticate the final age chunk before allowing any restore SQL to run.
	plain, err = decryptFile(file, identity)
	if err != nil {
		return err
	}
	if err := target.Restore(ctx, plain); err != nil {
		return err
	}
	if keys != nil {
		return keys(ctx, keyFiles)
	}
	return nil
}

func (a *Archive) validManifest(m Manifest, installation work.ID, key ed25519.PublicKey) bool {
	return installation != (work.ID{}) && m.Installation == installation && m.Size > 0 && m.Size <= a.maxSize &&
		m.Digest != (work.Digest{}) && validTime(m.CreatedAt) && len(key) == ed25519.PublicKeySize &&
		ed25519.Verify(key, m.signingInput(), m.Signature)
}

func (a *Archive) download(ctx context.Context, m Manifest, file io.Writer) error {
	digest := sha256.New()
	out := io.MultiWriter(file, digest)
	err := a.transfer(ctx, m, func(key string, size int) error {
		part, err := a.readObject(ctx, key)
		if err != nil {
			return err
		}
		if len(part) != size {
			return ErrIntegrity
		}
		_, err = out.Write(part)
		return err
	})
	if err != nil {
		return err
	}
	var actual work.Digest
	digest.Sum(actual[:0])
	if actual != m.Digest {
		return ErrIntegrity
	}
	return nil
}

func (a *Archive) transfer(ctx context.Context, m Manifest, part func(string, int) error) error {
	prefix := "archives/" + hex.EncodeToString(m.Digest[:]) + "/"
	for index, remaining := int64(0), m.Size; remaining > 0; index++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		size := min(remaining, ObjectSize)
		if err := part(prefix+strconv.FormatInt(index, 10), int(size)); err != nil {
			return err
		}
		remaining -= size
	}
	return nil
}

func decryptFile(file *os.File, identity age.Identity) (io.Reader, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return decryptArchive(file, identity)
}

func decryptArchive(source io.Reader, identity age.Identity) (io.Reader, error) {
	reader, err := age.Decrypt(source, identity)
	return reader, archiveReadFailure(err)
}

func authenticateArchive(plain io.Reader) error {
	_, err := io.Copy(io.Discard, plain)
	return archiveReadFailure(err)
}

func archiveReadFailure(err error) error {
	var file *os.PathError
	if err == nil || errors.As(err, &file) {
		return err
	}
	return ErrIntegrity
}

func (a *Archive) readObject(ctx context.Context, key string) ([]byte, error) {
	body, err := a.objects.Get(ctx, key)
	if errors.Is(err, ErrIntegrity) {
		return nil, ErrIntegrity
	}
	if err != nil {
		return nil, errors.Join(ErrObjectRead, err)
	}
	return body, nil
}

func validTime(at time.Time) bool { return !at.IsZero() && at.Year() > 0 && at.Year() <= 9999 }

func discard(file *os.File) {
	_ = file.Close()
	_ = os.Remove(file.Name())
}

type sizeWriter struct {
	dst       io.Writer
	remaining int64
}

func (w *sizeWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.remaining {
		return 0, ErrArchiveSize
	}
	n, err := w.dst.Write(p)
	w.remaining -= int64(n)
	return n, err
}
