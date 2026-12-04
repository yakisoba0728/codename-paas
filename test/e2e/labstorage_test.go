//go:build linux && integration

package e2e

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/codename-dev/codename/internal/platform/execargv"
)

// The lab's object storage stands for a public S3-compatible service: MinIO with TLS at the lab's s3 address, which
// the roles and the installation host's root commands reach from the role network's namespace as
// https://s3.lab.example.test and trust through the lab CA. The fixture prepares its buckets and users, and observes its
// objects, with mc in the storage's own container: mc reads the root credentials from its configuration file and each
// user's secret key from standard input redirected from a file, so no storage credential passes through an argument or
// an environment variable that the host's process table or the engine's container records show.

const (
	storageRole      = "s3"
	backupBucket     = "rc-bucket"
	checkpointBucket = "rc-checkpoints"
	storageRegion    = "us-east-1"
	// storageConfig is mc's configuration directory in the storage container, as the image's MC_CONFIG_DIR names it.
	storageConfig = "/tmp/.mc"
)

// labStorage is the lab's object storage of one stack.
type labStorage struct {
	s *fullStack
	// dir is the storage's directory on the host: its root credentials (secrets/), its server certificate (certs/) and
	// mc's configuration with the files mc reads and writes (mc/).
	dir string
}

// storageCredential is a storage user's key pair in the JSON the product's backup credentials take.
type storageCredential struct {
	Region      string `json:"region"`
	AccessKeyID string `json:"access_key_id"`
	SecretKey   string `json:"secret_key"`
}

// storagePolicy grants a storage user actions on one bucket: objects are the object actions, list whether it may list
// the bucket.
type storagePolicy struct {
	bucket  string
	objects []string
	list    bool
}

// startStorage starts the lab storage with the pinned MinIO image at the lab's s3 address and creates the backup and
// checkpoint buckets. The storage keeps its data in memory.
func (s *fullStack) startStorage() *labStorage {
	s.t.Helper()
	l := &labStorage{s: s, dir: filepath.Join(s.lab.dir, storageRole)}
	for _, sub := range []string{"", "secrets", "certs", "mc", "mc/certs", "mc/certs/CAs", "mc/in", "mc/out"} {
		require(s.t, os.Mkdir(filepath.Join(l.dir, sub), 0o700))
	}
	certificate, key := s.lab.issue(s.lab.host(storageRole))
	ca, err := os.ReadFile(filepath.Join(s.lab.dir, "ca.pem"))
	require(s.t, err)
	root := storageCredential{AccessKeyID: "rc-root-" + strings.ToLower(rand.Text()[:8]), SecretKey: rand.Text() + rand.Text()}
	s.canary("lab storage root key", []byte(root.SecretKey))
	config, err := json.Marshal(map[string]any{"version": "10", "aliases": map[string]any{"lab": map[string]string{
		"url": "https://" + s.lab.host(storageRole), "accessKey": root.AccessKeyID, "secretKey": root.SecretKey, "api": "S3v4", "path": "auto"}}})
	require(s.t, err)
	for name, data := range map[string][]byte{"certs/public.crt": certificate, "certs/private.key": key, "mc/certs/CAs/lab.crt": ca,
		"secrets/access_key": []byte(root.AccessKeyID), "secrets/secret_key": []byte(root.SecretKey), "mc/config.json": config} {
		require(s.t, os.WriteFile(filepath.Join(l.dir, name), data, 0o600))
	}
	s.removeOnCleanup(storageRole)
	// The image reads the root credentials from /run/secrets/access_key and secret_key. A tmpfs at /data takes the
	// place of the image's volume, so the storage leaves no volume behind.
	s.run(append(append([]string{"-d", "--name", s.container(storageRole), "--network", s.lab.name,
		"--ip", s.lab.hostAddress(storageRole).String()}, s.lab.hosts()...),
		"--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--sysctl", "net.ipv4.ip_unprivileged_port_start=443", "--tmpfs", "/data", "-e", "MINIO_BROWSER=off",
		"-v", filepath.Join(l.dir, "secrets")+":/run/secrets:ro", "-v", filepath.Join(l.dir, "certs")+":/certs:ro",
		"-v", filepath.Join(l.dir, "mc")+":"+storageConfig, pinnedImage(s.t, "minio"),
		"server", "/data", "--address", ":443", "--certs-dir", "/certs")...)
	s.wait("the lab storage", storageRole, l.ready)
	for _, bucket := range []string{backupBucket, checkpointBucket} {
		l.mc(s.t, "mb", "lab/"+bucket)
	}
	return l
}

// ready reports whether the storage answers its readiness check over TLS at its lab name.
func (l *labStorage) ready() bool {
	_, err := execargv.RunProductFixtureDocker(l.s.ctx, "exec", l.s.container(storageRole), "curl", "-sf", "-o", "/dev/null",
		"--cacert", storageConfig+"/certs/CAs/lab.crt", "https://"+l.s.lab.host(storageRole)+"/minio/health/ready")
	return err == nil
}

// endpoint is the storage's origin as destinations and the installation host's commands name it.
func (l *labStorage) endpoint() string { return "https://" + l.s.lab.host(storageRole) }

// mc runs mc in the storage container with the lab alias of its configuration and returns what it printed. A failure
// ends t's test.
func (l *labStorage) mc(t *testing.T, args ...string) []byte {
	t.Helper()
	return l.s.in(t).docker(append([]string{"exec", l.s.container(storageRole), "mc", "--no-color"}, args...)...)
}

// addUser creates a storage user with a policy of its own and returns its key pair. The secret key reaches mc on
// standard input from a file only the storage container reads, and the stack keeps it as a canary.
func (l *labStorage) addUser(t *testing.T, name string, policy storagePolicy) storageCredential {
	t.Helper()
	user := storageCredential{Region: storageRegion, AccessKeyID: "rc-" + name + "-" + strings.ToLower(rand.Text()[:8]),
		SecretKey: rand.Text() + rand.Text()}
	l.s.canary("lab storage "+name+" key", []byte(user.SecretKey))
	resources := []string{"arn:aws:s3:::" + policy.bucket + "/*"}
	statements := []map[string]any{{"Effect": "Allow", "Action": policy.objects, "Resource": resources}}
	if policy.list {
		statements = append(statements, map[string]any{"Effect": "Allow", "Action": []string{"s3:ListBucket"},
			"Resource": []string{"arn:aws:s3:::" + policy.bucket}})
	}
	document, err := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": statements})
	require(t, err)
	secret, rules := filepath.Join(l.dir, "mc", "in", name+".secret"), filepath.Join(l.dir, "mc", "in", name+".json")
	require(t, os.WriteFile(secret, []byte(user.SecretKey), 0o600))
	require(t, os.WriteFile(rules, document, 0o600))
	defer func() { require(t, os.Remove(secret)) }()
	l.s.in(t).docker("exec", l.s.container(storageRole), "sh", "-c", `mc --no-color admin user add lab "$1" < "$2"`, "add-user",
		user.AccessKeyID, storageConfig+"/in/"+name+".secret")
	l.mc(t, "admin", "policy", "create", "lab", "rc-"+name, storageConfig+"/in/"+name+".json")
	l.mc(t, "admin", "policy", "attach", "lab", "rc-"+name, "--user", user.AccessKeyID)
	return user
}

// objects lists a bucket's objects with their entity tags, by key.
func (l *labStorage) objects(t *testing.T, bucket string) map[string]string {
	t.Helper()
	listed := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(l.mc(t, "ls", "--recursive", "--json", "lab/"+bucket)))
	for scanner.Scan() {
		var entry struct {
			Status, Type, Key, ETag string
		}
		require(t, json.Unmarshal(scanner.Bytes(), &entry))
		if entry.Status != "success" || entry.Type != "file" || entry.Key == "" {
			t.Fatalf("the lab storage listed %s in %s: %s", entry.Type, bucket, redacted(scanner.Text()))
		}
		listed[entry.Key] = entry.ETag
	}
	require(t, scanner.Err())
	return listed
}

// contents copies a bucket's objects to the host and returns them by key. A bucket without objects has no contents.
func (l *labStorage) contents(t *testing.T, bucket string) map[string][]byte {
	t.Helper()
	listed := l.objects(t, bucket)
	copied := map[string][]byte{}
	if len(listed) == 0 {
		return copied
	}
	out := filepath.Join(l.dir, "mc", "out", bucket)
	defer func() { require(t, os.RemoveAll(out)) }()
	l.mc(t, "cp", "--recursive", "--quiet", "lab/"+bucket+"/", storageConfig+"/out/"+bucket+"/")
	err := filepath.WalkDir(out, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err == nil {
			key, _ := filepath.Rel(out, path)
			copied[filepath.ToSlash(key)] = data
		}
		return err
	})
	require(t, err)
	if !slices.Equal(slices.Sorted(maps.Keys(listed)), slices.Sorted(maps.Keys(copied))) {
		t.Fatalf("copied objects %v of %s, the bucket lists %v", slices.Sorted(maps.Keys(copied)), bucket, slices.Sorted(maps.Keys(listed)))
	}
	return copied
}

// pinnedImage is an image of tools/versions.lock by its name there, as reference@digest.
func pinnedImage(t *testing.T, name string) string {
	t.Helper()
	lock, err := os.ReadFile(filepath.Join("..", "..", "tools", "versions.lock"))
	if err != nil {
		t.Fatalf("read tools/versions.lock: %v", err)
	}
	for line := range strings.Lines(string(lock)) {
		if fields := strings.Split(strings.TrimSpace(line), "|"); len(fields) >= 4 && fields[0] == "image" && fields[1] == name {
			return fields[2] + "@" + fields[3]
		}
	}
	t.Fatalf("tools/versions.lock pins no %s image", name)
	return ""
}
