"""Read scoped host and container resources for the CI lab runners."""

import json
import os
from pathlib import Path
import subprocess
import time

KUBECONFIG = os.environ.get("CODENAME_HOST_KUBECONFIG") or "/etc/rancher/k3s/k3s.yaml"
DOCKER = ["docker", "--host=unix:///var/run/docker.sock"]
KUBE = ["kubectl", "--kubeconfig", KUBECONFIG, "--request-timeout=10s"]


def output(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def pins():
    return {tuple(fields[:2]): fields[2:] for line in Path("tools/versions.lock").read_text().splitlines()
            if (fields := line.split("|")) and len(fields) >= 3 and not line.startswith("#")}


def preflight(lab, lock):
    if lab == "k3s":
        actual = json.loads(output(*KUBE, "version", "-o", "json"))["serverVersion"]["gitVersion"]
    else:
        actual = output(*DOCKER, "version", "--format", "{{.Server.Version}}")
        lab = "docker"
    expected, = lock["reference", lab]
    if actual != expected:
        raise RuntimeError(f"{lab}: 필요한 버전 {expected}, 실제 {actual}")
    return actual


def residue(lab, label):
    if lab == "k3s":
        names = output(*KUBE, "get", "namespaces", "-l", label, "-o", "name")
        return {"namespaces": len(names.splitlines())}
    return {
        kind: len(output(*DOCKER, *command, "--filter", f"label={label}", "-q").splitlines())
        for kind, command in {
            "containers": ("ps", "-a"), "networks": ("network", "ls"), "volumes": ("volume", "ls"),
        }.items()
    }


def cgroup_stats(pid):
    path = Path(f"/proc/{pid}/cgroup").read_text().strip()
    hierarchy = path.removeprefix("0::").lstrip("/")
    group = Path("/sys/fs/cgroup") / hierarchy
    memory = dict(line.split() for line in (group / "memory.stat").read_text().splitlines())
    cpu = dict(line.split() for line in (group / "cpu.stat").read_text().splitlines())
    return {
        "anonymous_rss_bytes": int(memory["anon"]),
        "file_cache_bytes": int(memory["file"]),
        "shared_memory_bytes": int(memory["shmem"]),
        "cgroup_memory_current_bytes": int((group / "memory.current").read_text()),
        "cgroup_memory_peak_bytes": int((group / "memory.peak").read_text()),
        "cpu_usec": int(cpu["usage_usec"]),
    }


def sample_docker(label, labs, peers, previous):
    ids = output(*DOCKER, "ps", "--filter", f"label={label}", "--no-trunc", "-q").splitlines()
    for container in ids:
        try:
            pid, paused, rootfs, mounts = output(
                *DOCKER, "inspect", "--size", "--format",
                "{{.State.Pid}} {{.State.Paused}} {{.SizeRw}} {{json .Mounts}}", container
            ).split(maxsplit=3)
            targets = {mount["Destination"] for mount in json.loads(mounts) if mount["Type"] == "volume"}
            candidates = {"postgres": "/var/lib/postgresql", "dind": "/var/lib/docker"}
            mount = next((candidates[lab] for lab in labs if candidates[lab] in targets), None)
            if mount is None or pid == "0":
                continue
            stats = cgroup_stats(pid)
            cpu = stats["cpu_usec"]
            rootfs = int(rootfs)
        except (FileNotFoundError, subprocess.CalledProcessError):
            # A resource can exit between listing, inspecting and reading its cgroup.
            continue
        peaks = peers.setdefault(container, {"cpu_sampled_peak_millicores": 0, "volume_bytes": 0})
        now = time.monotonic()
        earlier, earlier_cpu = previous.get(container, (now, cpu))
        previous[container] = now, cpu
        if now > earlier:
            rate = round((cpu - earlier_cpu) / ((now - earlier) * 1000))
            peaks["cpu_sampled_peak_millicores"] = max(peaks["cpu_sampled_peak_millicores"], rate)
        for key, value in {**stats, "rootfs_bytes": rootfs}.items():
            peaks[key] = max(peaks.get(key, 0), value)
        if paused == "true":
            continue
        try:
            usage = subprocess.run([*DOCKER, "exec", container, "du", "-sk", mount],
                                   capture_output=True, text=True, timeout=15)
        except subprocess.TimeoutExpired:
            # A fault-injection test can pause the container after inspect.
            # The runner still requires a successful volume sample for every container.
            continue
        size, _, _ = usage.stdout.partition("\t")
        if usage.returncode == 0 and size.isdecimal():
            peaks["volume_bytes"] = max(peaks["volume_bytes"], int(size) * 1024)


def temporary_bytes(directory):
    blocks = 0
    for root, _, files in os.walk(directory):
        for name in files:
            try:
                blocks += (Path(root) / name).lstat().st_blocks
            except FileNotFoundError:
                continue
    return blocks * 512
