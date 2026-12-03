"""Run the product BuildKit suite on a private, offline Docker daemon."""

import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab_resources import DOCKER, pins


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def load_image(container, reference):
    if subprocess.run([*DOCKER, "image", "inspect", reference], stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL).returncode:
        run(*DOCKER, "pull", reference)
    repository, digest = reference.split("@")
    repository = repository.rsplit(":", 1)[0]
    with subprocess.Popen([*DOCKER, "save", reference], stdout=subprocess.PIPE) as saved, \
         subprocess.Popen([*DOCKER, "exec", "-i", container, "docker", "load"], stdin=subprocess.PIPE) as loaded:
        try:
            with tarfile.open(fileobj=saved.stdout, mode="r|*") as archive, \
                 tarfile.open(fileobj=loaded.stdin, mode="w|") as destination:
                for member in archive:
                    data = archive.extractfile(member) if member.isfile() else None
                    if member.name == "index.json":
                        # Docker omits the name when saving a digest. Restore the name without changing its content.
                        index = json.load(data)
                        matches = [image for image in index["manifests"] if image["digest"] == digest]
                        if len(matches) != 1:
                            raise RuntimeError(f"BuildKit 픽스처 이미지 digest 불일치: {reference}")
                        index["manifests"] = matches
                        matches[0].setdefault("annotations", {}).update({
                            "io.containerd.image.name": f"{repository}:cn-runbuild-fixture",
                            "org.opencontainers.image.ref.name": "cn-runbuild-fixture",
                        })
                        encoded = json.dumps(index).encode()
                        member.size = len(encoded)
                        data = io.BytesIO(encoded)
                    destination.addfile(member, data)
            loaded.stdin.close()
            if saved.wait() or loaded.wait():
                raise RuntimeError(f"BuildKit 픽스처 이미지 적재 실패: {reference}")
        except BaseException:
            saved.kill()
            loaded.kill()
            raise
    run(*DOCKER, "exec", container, "docker", "image", "inspect", reference, "--format={{.Id}}")


def build_and_test(path, package, selection):
    lock = pins()
    images = ["@".join(lock["image", name][:2]) for name in ("docker", "buildkit", "registry", "postgres")]
    label = os.environ["CODENAME_IR0_GATE_ID"]
    name = f"{label}-runbuild"
    with tempfile.TemporaryDirectory(prefix="runbuild-") as directory:
        binary = Path(directory) / "supply.test"
        run("go", "test", "-tags=integration", "-p=2", "-c", "-o", binary, f"./{path}",
            env=os.environ | {"CGO_ENABLED": "0"})
        container = run(*DOCKER, "create", "--name", name, "--label", f"codename.example/ir0-gate={label}",
                        "--privileged", "--cgroupns=private", "--network=none", "--env=DOCKER_TLS_CERTDIR=",
                        "--volume", f"{directory}:/fixture:ro", "--volume", f"{Path.cwd()}:/repo:ro",
                        images[0], stdout=subprocess.PIPE, text=True).stdout.strip()
        node = [*DOCKER, "exec", container]
        try:
            run(*DOCKER, "start", container)
            for _ in range(30):
                if subprocess.run([*node, "docker", "info"], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL, timeout=5).returncode == 0:
                    break
                time.sleep(1)
            else:
                run(*DOCKER, "logs", "--tail=60", container)
                raise RuntimeError("BuildKit의 DinD 데몬이 준비되지 않았습니다.")
            run(*node, "cp", "/usr/local/bin/docker", "/usr/bin/docker")
            for image in images:
                load_image(container, image)
            with subprocess.Popen(
                [*DOCKER, "exec", "--workdir", f"/repo/{path}", "--env=CODENAME_TEST_POSTGRES=1",
                 "--env=CODENAME_TEST_BUILDKIT=1", "--env=TESTCONTAINERS_RYUK_DISABLED=true",
                 container, "/fixture/supply.test", "-test.v=test2json", "-test.timeout=8m", "-test.run", selection],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            ) as tests:
                try:
                    run("go", "tool", "test2json", "-t", "-p", package, stdin=tests.stdout)
                    if tests.wait():
                        raise RuntimeError("RunBuild 제품 시험 실패")
                finally:
                    if tests.poll() is None:
                        tests.kill()
        finally:
            run(*DOCKER, "rm", "-fv", container)


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        build_and_test(*sys.argv[1:])
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
