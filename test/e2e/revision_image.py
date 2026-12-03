"""Build the single-layer linux/amd64 fixture with canonical OCI bytes."""

from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
BUILD_ID = "codename-revision-fixture-v2"
REPO = "example.invalid/codename-revision-fixture"


def tar(entries, stream):
    with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data, mode in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            archive.addfile(info, BytesIO(data))


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def locked_images(kind):
    lock = HERE.parents[1] / "tools" / "versions.lock"
    return {parts[1]: (parts[2], parts[3]) for line in lock.read_text().splitlines()
            if (parts := line.split("|"))[0] == kind}


def image_pins():
    return {name: digest for name, (_, digest) in locked_images("fixture-image").items()}


def build(directory, check_pin=True):
    binary = directory / "responder"
    subprocess.run(
        ["go", "build", "-trimpath", "-buildvcs=false", "-p=4", "-ldflags=-s -w -buildid=", "-o", binary,
         "./test/e2e/revisionfixture"],
        env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64", GOAMD64="v1", GOFLAGS="", GOEXPERIMENT="", GOTOOLCHAIN="go1.27.4"), check=True,
    )
    layer = BytesIO()
    tar([("responder", binary.read_bytes(), 0o755)], layer)
    entries = []

    def blob(kind, data):
        digest = sha256(data).hexdigest()
        entries.append((f"blobs/sha256/{digest}", data, 0o644))
        return {"mediaType": "application/vnd.oci.image." + kind, "digest": "sha256:" + digest, "size": len(data)}

    platform = {"os": "linux", "architecture": "amd64"}
    content = blob("layer.v1.tar", layer.getvalue())
    config = blob("config.v1+json", canonical({
        **platform,
        "config": {"Entrypoint": ["/responder"], "User": "65532:65532", "ExposedPorts": {"8080/tcp": {}}},
        "rootfs": {"type": "layers", "diff_ids": [content["digest"]]},
    }))
    manifest = blob("manifest.v1+json", canonical({
        "schemaVersion": 2, "config": config, "layers": [content],
    }))
    digest = manifest["digest"]
    if check_pin and digest != image_pins()[BUILD_ID]:
        raise ValueError(f"픽스처 digest 불일치 ({digest})")
    manifest.update(platform=platform, annotations={
        "org.opencontainers.image.ref.name": "fixture",
        "io.containerd.image.name": REPO + ":fixture",
    })
    entries.extend([
        ("index.json", canonical({"schemaVersion": 2, "manifests": [manifest]}), 0o644),
        ("oci-layout", canonical({"imageLayoutVersion": "1.0.0"}), 0o644),
    ])
    path = directory / "revision-fixture.tar"
    with path.open("wb") as stream:
        tar(entries, stream)
    return path, digest, config["digest"]


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--print-unpinned", action="store_true")
    args = parser.parse_args()
    print(build(args.directory, check_pin=not args.print_unpinned)[1])
