//go:build linux

package bootstrap

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/codename-dev/codename/internal/adapters/backup"
	"github.com/codename-dev/codename/internal/adapters/postgres"
	"github.com/codename-dev/codename/internal/domain/recovery"
	"github.com/codename-dev/codename/internal/platform/errcode"
	"github.com/codename-dev/codename/internal/platform/secretvalue"
	"github.com/codename-dev/codename/internal/platform/validate"
	"github.com/codename-dev/codename/internal/platform/work"
	"github.com/codename-dev/codename/internal/ports"
)

const checkpointKeysPath = "/etc/codename/checkpoint-keys"

type checkpointKeyFiles struct {
	path      string
	signerUID int
	recipient string
}

func withCheckpointKeyFiles(run func(checkpointKeyFiles) error) error {
	account, err := user.Lookup("codename-signer")
	if err != nil {
		return recovery.ErrCheckpoint
	}
	uid, uidErr := strconv.Atoi(account.Uid)
	gid, gidErr := strconv.Atoi(account.Gid)
	if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 || os.Geteuid() != 0 {
		return recovery.ErrCheckpoint
	}
	err = os.Mkdir(checkpointKeysPath, 0o700)
	if err == nil {
		if err := os.Chown(checkpointKeysPath, 0, gid); err != nil {
			return err
		}
		if err := os.Chmod(checkpointKeysPath, 0o710); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(checkpointKeysPath)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o710 || !validate.OwnerAndGroupAre(info, 0, gid) {
		return recovery.ErrCheckpoint
	}
	return (SecretKeyFiles{Manifest: filepath.Join(checkpointKeysPath, ".lock")}).WithLock(func() error {
		return run(checkpointKeyFiles{path: checkpointKeysPath, signerUID: uid})
	})
}

func (files checkpointKeyFiles) QuarantineUncommitted(committed map[string]bool) error {
	dir, err := openKeyDirectory(filepath.Join(files.path, ".lock"))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	list, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = list.Close() }()
	entries, err := list.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, name := range entries {
		id, extension, found := strings.Cut(name, ".")
		if !found || committed[id] || !checkpointKeyFileName(id, extension) {
			continue
		}
		info, err := dir.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || !validate.SingleLink(info) {
			return recovery.ErrCheckpoint
		}
		if err := dir.Chown(name, 0, 0); err != nil {
			return err
		}
		if err := dir.Rename(name, ".uncommitted-"+name); err != nil {
			return err
		}
	}
	return list.Sync()
}

func checkpointKeyFileName(id, extension string) bool {
	if len(id) != 64 || (extension != "age" && extension != "seed" && extension != "recipient") {
		return false
	}
	decoded, err := hex.DecodeString(id)
	return err == nil && hex.EncodeToString(decoded) == id
}

func (files checkpointKeyFiles) Stage(installation work.ID, generation work.Generation, previous *postgres.CheckpointKeyRef) (ed25519.PublicKey, error) {
	if files.recipient == "" {
		if previous == nil {
			return nil, recovery.ErrCheckpoint
		}
		recipient, err := files.readRecipient(*previous)
		if err != nil {
			return nil, recovery.ErrCheckpoint
		}
		files.recipient = recipient
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	seed := key.Seed()
	defer clear(seed)
	ref := postgres.CheckpointKeyRef{Installation: installation, Generation: generation, Public: public}
	wrapped, err := backup.WrapCheckpointKey(archiveCheckpointRef(ref), seed, files.recipient)
	if err != nil {
		return nil, err
	}
	if err := files.install(ref, seed, wrapped); err != nil {
		return nil, err
	}
	return public, nil
}

func (files checkpointKeyFiles) install(ref postgres.CheckpointKeyRef, seed, wrapped []byte) error {
	dir, err := openKeyDirectory(filepath.Join(files.path, ref.ID()))
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	for _, file := range []struct {
		ext  string
		uid  int
		body []byte
	}{{".seed", files.signerUID, seed}, {".age", 0, wrapped}, {".recipient", 0, wrapProof(files.recipient, wrapped)}} {
		out, err := dir.OpenFile(ref.ID()+file.ext, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
		if err != nil {
			return err
		}
		if err := errors.Join(writeKeyReplacement(out, file.uid, file.body), out.Close()); err != nil {
			return err
		}
	}
	f, err := dir.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func (files checkpointKeyFiles) Check(ref postgres.CheckpointKeyRef) error {
	key, err := files.read(ref)
	defer clear(key)
	if err != nil {
		return err
	}
	_, recipient, err := files.readWrapped(ref)
	if err != nil {
		return err
	}
	if files.recipient != "" && recipient != files.recipient {
		return recovery.ErrCheckpoint
	}
	return nil
}

type checkpointWrapProof struct {
	Recipient string
	Digest    work.Digest
}

func wrapProof(recipient string, wrapped []byte) []byte {
	encoded, _ := json.Marshal(checkpointWrapProof{recipient, sha256.Sum256(wrapped)})
	return encoded
}

func (files checkpointKeyFiles) readRecipient(ref postgres.CheckpointKeyRef) (string, error) {
	_, recipient, err := files.readWrapped(ref)
	return recipient, err
}

func (files checkpointKeyFiles) readWrapped(ref postgres.CheckpointKeyRef) ([]byte, string, error) {
	path := filepath.Join(files.path, ref.ID())
	raw, err := readSecretKeyFile(path+".recipient", 0, recipientKeyLimit)
	if err != nil {
		return nil, "", checkpointFileReadFailure(err)
	}
	var proof checkpointWrapProof
	if json.Unmarshal(raw, &proof) != nil || !backup.CheckpointRecipientValid(proof.Recipient) {
		return nil, "", recovery.ErrCheckpoint
	}
	wrapped, err := readSecretKeyFile(path+".age", 0, protectedFileLimit)
	if err != nil {
		return nil, "", checkpointFileReadFailure(err)
	}
	if work.Digest(sha256.Sum256(wrapped)) != proof.Digest {
		return nil, "", recovery.ErrCheckpoint
	}
	return wrapped, proof.Recipient, nil
}

func (files checkpointKeyFiles) read(ref postgres.CheckpointKeyRef) (ed25519.PrivateKey, error) {
	seed, err := readCheckpointSignerSeed(filepath.Join(files.path, ref.ID()+".seed"), files.signerUID)
	defer clear(seed)
	if err != nil {
		return nil, checkpointFileReadFailure(err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, recovery.ErrCheckpoint
	}
	key := ed25519.NewKeyFromSeed(seed)
	if !ref.Public.Equal(key.Public()) {
		clear(key)
		return nil, recovery.ErrCheckpoint
	}
	return key, nil
}

func checkpointFileReadFailure(err error) error {
	if errors.Is(err, errSecretKeyIO) {
		return errors.Join(recovery.ErrCheckpoint, err)
	}
	return recovery.ErrCheckpoint
}

func runCheckpointKeys(ctx context.Context, args []string, output io.Writer) int {
	if len(args) == 0 {
		return reportCheckpointError(output, errcode.CLI001)
	}
	if os.Geteuid() != 0 {
		return reportCheckpointError(output, errcode.REQ006)
	}
	if args[0] == "restore" {
		if err := restoreLocalCheckpointKey(ctx, args[1:]); err != nil {
			return reportCheckpointError(output, err)
		}
		_, _ = fmt.Fprintln(output, "checkpoint signing key restored")
		return 0
	}
	flags := flag.NewFlagSet("checkpoint key "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	recoveryFile := flags.String("recovery-key", "", "offline Ed25519 recovery seed file")
	recipient := flags.String("backup-recipient", "", "CP backup public recipient")
	rotate := args[0] == "rotate"
	if (args[0] != "init" && !rotate) || flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *recoveryFile == "" ||
		(!rotate && *recipient == "") {
		_, _ = fmt.Fprintln(output, "usage: codename-server checkpoint key init|rotate --recovery-key <file> [--backup-recipient <age recipient>]")
		return 2
	}
	if err := delegateLocalCheckpointKey(ctx, *recoveryFile, *recipient, rotate); err != nil {
		return reportCheckpointError(output, err)
	}
	_, _ = fmt.Fprintln(output, "checkpoint signing key ready")
	return 0
}

func delegateLocalCheckpointKey(ctx context.Context, recoveryFile, recipient string, rotate bool) error {
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil || installation == (work.ID{}) {
		return recovery.ErrCheckpoint
	}
	seed, err := readSecretKeyFile(recoveryFile, 0, ed25519.SeedSize)
	defer clear(seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return recovery.ErrCheckpoint
	}
	root := ed25519.NewKeyFromSeed(seed)
	defer clear(root)
	store, err := openCheckpointDB(ctx, os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), postgres.Recovery)
	if err != nil {
		return err
	}
	defer store.Close()
	return withCheckpointKeyFiles(func(files checkpointKeyFiles) error {
		if recipient != "" {
			if !backup.CheckpointRecipientValid(recipient) {
				return recovery.ErrCheckpoint
			}
			files.recipient = recipient
		}
		return store.DelegateCheckpointKey(ctx, installation, root, rotate, files)
	})
}

const verifiedCheckpointRecipient = "/etc/codename/checkpoint-keys/restore-recipient"

func archiveCheckpointRef(ref postgres.CheckpointKeyRef) ports.BackupCheckpointKey {
	return ports.BackupCheckpointKey{Installation: ref.Installation, Generation: ref.Generation, Public: ref.Public}
}

func (files checkpointKeyFiles) backup(ref *ports.BackupCheckpointKey, recipient string) ([]byte, error) {
	key := postgres.CheckpointKeyRef{Installation: ref.Installation, Generation: ref.Generation, Public: ref.Public}
	seed, err := os.Lstat(filepath.Join(files.path, key.ID()+".seed"))
	if err != nil || !validSecretKeyFile(seed, files.signerUID) || seed.Mode().Perm() != 0o400 || seed.Size() != ed25519.SeedSize {
		return nil, recovery.ErrCheckpoint
	}
	wrapped, stored, err := files.readWrapped(key)
	if err != nil || stored != recipient {
		return nil, recovery.ErrCheckpoint
	}
	return wrapped, nil
}

func restoreLocalCheckpointKey(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("checkpoint key restore", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	digest := flags.String("from", "", "verified backup artifact digest")
	kitPath := flags.String("recovery-kit", "", "offline recovery kit")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *digest == "" || *kitPath == "" {
		return errcode.CLI001
	}
	installation, err := work.ParseID(os.Getenv("CODENAME_INSTALLATION_ID"))
	if err != nil || installation == (work.ID{}) {
		return errcode.REQ006
	}
	encoded := strings.TrimPrefix(*digest, "sha256:")
	var artifact work.Digest
	size, err := hex.Decode(artifact[:], []byte(encoded))
	if err != nil || size != len(artifact) || artifact.String() != encoded {
		return errcode.REQ006
	}
	rawKit, err := readSecretKeyFile(*kitPath, 0, protectedFileLimit)
	defer clear(rawKit)
	var kit restoreKit
	if err != nil {
		return localKeyRestoreFailure(err)
	}
	if json.Unmarshal(rawKit, &kit) != nil || !validRestoreIdentity(kit.BackupIdentity) {
		return errcode.REQ006
	}
	verify, err := hex.DecodeString(kit.BackupVerifyKey)
	if err != nil || len(verify) != ed25519.PublicKeySize {
		return errcode.REQ006
	}
	root, err := hex.DecodeString(kit.CheckpointVerifyKey)
	if err != nil || len(root) != ed25519.PublicKeySize {
		return errcode.REQ006
	}
	err = withCheckpointKeyFiles(func(files checkpointKeyFiles) error {
		return files.restore(ctx, installation, artifact, kit, verify, root, restoreStart.openArchive)
	})
	if err != nil {
		return localKeyRestoreFailure(err)
	}
	return nil
}

func (files checkpointKeyFiles) restore(ctx context.Context, installation work.ID, artifact work.Digest,
	kit restoreKit, verify, root ed25519.PublicKey,
	openArchive func(restoreStart, work.ID) (*backup.Archive, work.ID, func(), error),
) error {
	scratch, err := os.MkdirTemp("", "codename-checkpoint-restore-")
	if err != nil {
		return errcode.New(errcode.PLATFORM001, err)
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	archive, organization, release, err := openArchive(restoreStart{
		storage: os.Getenv("CODENAME_BACKUP_CREDENTIAL_FILE"), scratch: scratch,
	}, installation)
	if err != nil {
		return err
	}
	defer release()
	secret := secretvalue.New([]byte(kit.BackupIdentity))
	defer secret.Destroy()
	manifest, err := archive.LoadManifest(ctx, artifact, installation, verify, secret)
	if err != nil {
		return verificationFailure(err)
	}
	if manifest.Organization == nil || *manifest.Organization != organization {
		return errcode.BACKUP001
	}
	member, err := archive.VerifiedKeyFiles(ctx, manifest, installation, verify, secret)
	if err != nil {
		return verificationFailure(err)
	}
	dsn, err := readPrivateAPISecret(os.Getenv("CODENAME_RECOVERY_DATABASE_DSN_FILE"), 4096)
	if err != nil {
		return localKeyRestoreFailure(err)
	}
	defer clear(dsn)
	store, err := postgres.Open(ctx, strings.TrimSpace(string(dsn)), postgres.Recovery, 2)
	if err != nil {
		return postgres.BackupDatabaseFailure(err)
	}
	defer store.Close()
	ref, err := store.ActiveCheckpointKey(ctx, installation, root)
	if err != nil {
		return verificationFailure(err)
	}
	seed, err := backup.OpenCheckpointKey(member.CheckpointSigning, secret, archiveCheckpointRef(ref))
	defer clear(seed)
	if err != nil {
		return verificationFailure(err)
	}
	files.recipient, err = backup.CheckpointRecipient(secret)
	if err != nil {
		return verificationFailure(err)
	}
	return files.restoreMissingSeed(ref, seed, member.CheckpointSigning)
}

func (files checkpointKeyFiles) restoreMissingSeed(ref postgres.CheckpointKeyRef, seed, wrapped []byte) error {
	err := files.Check(ref)
	if err == nil {
		return nil
	}
	if errors.Is(err, errSecretKeyIO) {
		return errcode.New(errcode.PLATFORM001, err)
	}
	dir, err := os.OpenRoot(files.path)
	if err != nil {
		return localKeyRestoreFailure(err)
	}
	defer func() { _ = dir.Close() }()
	_, err = dir.Lstat(ref.ID() + ".seed")
	if err == nil {
		return errcode.REQ006
	}
	if !errors.Is(err, os.ErrNotExist) {
		return localKeyRestoreFailure(err)
	}
	for _, file := range []struct {
		ext  string
		body []byte
	}{{".age", wrapped}, {".recipient", wrapProof(files.recipient, wrapped)}} {
		path := filepath.Join(files.path, ref.ID()+file.ext)
		if err := publishRestoredKeyFile(path, 0, file.body, protectedFileLimit); err != nil {
			return err
		}
	}
	return publishRestoredKeyFile(filepath.Join(files.path, ref.ID()+".seed"), files.signerUID, seed, ed25519.SeedSize)
}
