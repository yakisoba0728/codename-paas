"""Run the product BuildKit suite on a private, offline Docker daemon."""

from contextlib import contextmanager
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab_resources import DOCKER, pins


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


@contextmanager
def oci_source(reference, label):
    socket = "/run/cn-runbuild-oci/containerd.sock"
    container = run(*DOCKER, "create", "--label", f"codename.example/ir0-gate={label}",
                    "--entrypoint", "/bin/containerd", reference,
                    "--root", "/var/lib/cn-runbuild-oci", "--state", "/run/cn-runbuild-oci", "--address", socket,
                    stdout=subprocess.PIPE, text=True).stdout.strip()
    ctr = [*DOCKER, "exec", container, "/bin/ctr", "--address", socket]
    try:
        run(*DOCKER, "start", container)
        for _ in range(30):
            if subprocess.run([*ctr, "version"], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=5).returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("BuildKit OCI 원본 저장소가 준비되지 않았습니다.")
        yield ctr
    finally:
        run(*DOCKER, "rm", "-fv", container)


def load_image(source, container, reference, platform):
    repository = reference.split("@")[0].rsplit(":", 1)[0]
    tag = f"{repository}:cn-runbuild-fixture"
    fetch = [*source, "content", "fetch", "--platform", platform, "--skip-metadata", reference]
    try:
        run(*fetch)
    except subprocess.CalledProcessError:
        time.sleep(1)
        run(*fetch)
    run(*source, "images", "tag", reference, tag)
    # Export the pinned OCI index directly, since Docker's vfs store reconstructs the archive.
    export = [*source, "images", "export", "--platform", platform, "--skip-manifest-json", "/dev/stdout", tag]
    for attempt in range(3):
        with tempfile.TemporaryFile() as archive:
            try:
                run(*export, stdout=archive)
                archive.seek(0)
                run(*DOCKER, "exec", "-i", container, "docker", "load", stdin=archive)
                run(*DOCKER, "exec", container, "docker", "image", "inspect", reference, "--format={{.Id}}")
            except subprocess.CalledProcessError as error:
                if attempt == 2:
                    raise RuntimeError(f"BuildKit 픽스처 이미지 적재 실패: {reference}") from error
            else:
                return


def save_coverage(source, evidence):
    postgres_prefix = "github.com/codename-dev/codename/internal/adapters/postgres/"
    with source.open() as profile, (evidence / "postgres-runbuild-coverage.out").open("w") as postgres, \
            (evidence / "product-runbuild-coverage.out").open("w") as adapters:
        header = profile.readline()
        postgres.write(header)
        adapters.write(header)
        for line in profile:
            destination = postgres if line.startswith(postgres_prefix) else adapters
            destination.write(line)


def build_and_test(path, package, selection, evidence):
    lock = pins()
    images = ["@".join(lock["image", name][:2]) for name in ("docker", "buildkit", "registry", "postgres")]
    source_image = "@".join(lock["image", "k3s"][:2])
    label = os.environ["CODENAME_IR0_GATE_ID"]
    name = f"{label}-runbuild"
    platform = run(*DOCKER, "version", "--format={{.Server.Os}}/{{.Server.Arch}}",
                   stdout=subprocess.PIPE, text=True).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="runbuild-") as directory:
        fixture = Path(directory) / "fixture"
        fixture.mkdir()
        coverage = Path(directory) / "coverage"
        coverage.mkdir()
        binary = fixture / "supply.test"
        packages = ("./internal/adapters/postgres", "./internal/adapters/buildkit",
                    "./internal/transport/egress/githubread", "./internal/transport/egress/ociregistry")
        run("go", "test", "-tags=integration", "-p=2", "-c", "-covermode=atomic",
            "-coverpkg=" + ",".join(packages), "-o", binary, f"./{path}",
            env=os.environ | {"CGO_ENABLED": "0"})
        container = run(*DOCKER, "create", "--name", name, "--label", f"codename.example/ir0-gate={label}",
                        "--privileged", "--cgroupns=private", "--network=none", "--env=DOCKER_TLS_CERTDIR=",
                        "--volume", f"{fixture}:/fixture:ro", "--volume", f"{Path.cwd()}:/repo:ro",
                        "--volume", f"{coverage}:/coverage",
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
            with oci_source(source_image, label) as source:
                for image in images:
                    load_image(source, container, image, platform)
            with subprocess.Popen(
                [*DOCKER, "exec", "--workdir", f"/repo/{path}", "--env=CODENAME_TEST_POSTGRES=1",
                 "--env=CODENAME_TEST_BUILDKIT=1", "--env=TESTCONTAINERS_RYUK_DISABLED=true",
                 container, "/fixture/supply.test", "-test.v=test2json", "-test.timeout=8m",
                 "-test.coverprofile=/coverage/runbuild.out", "-test.run", selection],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            ) as tests:
                try:
                    run("go", "tool", "test2json", "-t", "-p", package, stdin=tests.stdout)
                    if tests.wait():
                        raise RuntimeError("RunBuild 제품 시험 실패")
                finally:
                    if tests.poll() is None:
                        tests.kill()
            save_coverage(coverage / "runbuild.out", Path(evidence))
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
