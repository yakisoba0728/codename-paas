// Command connector-image packages and publishes the Linux amd64 RC connector.
package main

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

var (
	localTag = regexp.MustCompile(`^127\.0\.0\.1:([0-9]{1,5})/codename/connector:([a-f0-9]{40})$`)
	baseRef  = regexp.MustCompile(`^docker\.io/library/busybox:1\.[0-9]+\.[0-9]+@sha256:[a-f0-9]{64}$`)
)

func main() {
	log.SetFlags(0)
	if len(os.Args) != 6 {
		log.Fatal("사용법: connector-image BASE TAG AGENT LAYER OCI_DIRECTORY")
	}
	if err := publish(os.Args[1], os.Args[2], os.Args[3], os.Args[4], os.Args[5]); err != nil {
		log.Fatal(err)
	}
}

func publish(base, tag, agent, layerPath, directory string) error {
	pin := localTag.FindStringSubmatch(tag)
	if pin == nil || !baseRef.MatchString(base) {
		return errors.New("고정 BusyBox 기반 이미지와 루프백 대상 태그가 필요합니다")
	}
	if port, err := strconv.ParseUint(pin[1], 10, 16); err != nil || port == 0 {
		return errors.New("유효한 루프백 포트가 필요합니다")
	}
	ref, err := name.NewTag(tag, name.Insecure, name.StrictValidation)
	if err != nil {
		return err
	}
	baseDigest, err := name.NewDigest(base)
	if err != nil {
		return err
	}
	image, err := remote.Image(baseDigest)
	if err != nil {
		return err
	}
	if err := writeAgentLayer(agent, layerPath); err != nil {
		return err
	}
	layer, err := tarball.LayerFromFile(layerPath, tarball.WithMediaType(types.OCILayer))
	if err != nil {
		return err
	}
	image, err = mutate.AppendLayers(image, layer)
	if err != nil {
		return err
	}
	config, err := image.ConfigFile()
	if err != nil {
		return err
	}
	if config.OS != "linux" || config.Architecture != "amd64" {
		return errors.New("기반 이미지의 플랫폼이 linux/amd64가 아닙니다")
	}
	config.Config.User = "10001:10001"
	config.Config.Entrypoint = []string{"/codename-agent"}
	config.Config.Cmd = nil
	config.Config.Labels = map[string]string{"org.opencontainers.image.revision": pin[2]}
	image, err = mutate.ConfigFile(image, config)
	if err != nil {
		return err
	}
	image = mutate.MediaType(mutate.ConfigMediaType(image, types.OCIConfigJSON), types.OCIManifestSchema1)
	index := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex), mutate.IndexAddendum{
		Add: image, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}},
	})
	indexDigest, err := index.Digest()
	if err != nil {
		return err
	}
	imageDigest, err := image.Digest()
	if err != nil {
		return err
	}
	// Syft reads the same platform manifest that is published below.
	if _, err := layout.Write(directory, index); err != nil {
		return err
	}
	if err := remote.WriteIndex(ref, index); err != nil {
		return err
	}
	fmt.Printf("%s\t%s\n", indexDigest, imageDigest)
	return nil
}

func writeAgentLayer(agent, path string) (err error) {
	in, err := os.OpenInRoot(filepath.Dir(agent), filepath.Base(agent))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	stat, err := in.Stat()
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	out, err := root.OpenFile(filepath.Base(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	layer := tar.NewWriter(out)
	if err := layer.WriteHeader(&tar.Header{Name: "codename-agent", Mode: 0o755, Size: stat.Size()}); err != nil {
		return err
	}
	if _, err := io.Copy(layer, in); err != nil {
		return err
	}
	return layer.Close()
}
