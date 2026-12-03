"""Run the IR-0 live labs and archive scoped Linux resource measurements."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import uuid

KUBECONFIG = "/etc/rancher/k3s/k3s.yaml"
DOCKER = ["docker", "--host=unix:///var/run/docker.sock"]
KUBE = ["kubectl", "--kubeconfig", KUBECONFIG, "--request-timeout=10s"]
LABS = {
    "postgres": ("CODENAME_TEST_POSTGRES", ("TestPostgres_Bundle", "TestDocker_CanceledProvisioning", "TestLiveImagePins")),
    "dind": ("CODENAME_TEST_DIND", ("TestDinD_IndependentDaemons", "TestDinDOptions")),
    "k3s": ("CODENAME_TEST_K3S", ("TestK3s_NamespaceBoundary",)),
}
METRICS = ("anonymous_rss_bytes", "cpu_usec", "rootfs_bytes", "volume_bytes")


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
    return int(memory["anon"]), int(cpu["usage_usec"])


def sample_docker(label, lab, peers, previous):
    ids = output(*DOCKER, "ps", "--filter", f"label={label}", "--no-trunc", "-q").splitlines()
    for container in ids:
        try:
            pid = output(*DOCKER, "inspect", "--format", "{{.State.Pid}}", container)
            rss, cpu = cgroup_stats(pid)
            rootfs = int(output(*DOCKER, "inspect", "--size", "--format", "{{.SizeRw}}", container))
            mount = {"postgres": "/var/lib/postgresql", "dind": "/var/lib/docker"}[lab]
            usage = subprocess.run([*DOCKER, "exec", container, "du", "-sk", mount],
                                   capture_output=True, text=True, timeout=15)
            size, _, _ = usage.stdout.partition("\t")
            if not size.isdecimal():
                continue
            volume = int(size) * 1024
        except (FileNotFoundError, subprocess.CalledProcessError):
            # A resource can exit between listing, inspecting and reading its cgroup.
            continue
        peaks = peers.setdefault(container, dict.fromkeys((*METRICS, "cpu_sampled_peak_millicores"), 0))
        now = time.monotonic()
        earlier, earlier_cpu = previous.get(container, (now, cpu))
        previous[container] = now, cpu
        if now > earlier:
            rate = round((cpu - earlier_cpu) / ((now - earlier) * 1000))
            peaks["cpu_sampled_peak_millicores"] = max(peaks["cpu_sampled_peak_millicores"], rate)
        for key, value in zip(METRICS, (rss, cpu, rootfs, volume), strict=True):
            peaks[key] = max(peaks[key], value)


def temporary_bytes(directory):
    blocks = 0
    for root, _, files in os.walk(directory):
        for name in files:
            try:
                blocks += (Path(root) / name).lstat().st_blocks
            except FileNotFoundError:
                continue
    return blocks * 512


def passed_tests(path, required):
    passed = set()
    skipped = set()
    with path.open() as events:
        for line in events:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("Action") == "pass":
                passed.add(event.get("Test"))
            if event.get("Action") == "skip":
                skipped.add(event.get("Test", "<package>"))
    missing = set(required) - passed
    if missing or skipped:
        raise RuntimeError(f"필수 시험 미통과 {sorted(missing)}, 건너뛴 시험 {sorted(skipped)}")


def execute(lab, evidence, gate, lock, report):
    toggle, required = LABS[lab]
    env = {
        **os.environ, **dict.fromkeys((name for name, _ in LABS.values()), "0"),
        toggle: "1", "KUBECONFIG": KUBECONFIG, "TESTCONTAINERS_RYUK_DISABLED": "true",
        "CODENAME_IR0_GATE_ID": gate,
    }
    label = f"codename.example/ir0-gate={gate}"
    events = evidence / f"{lab}.test.jsonl"
    usage = evidence / f"{lab}.process-usage.json"
    started = time.monotonic()
    peers = {}
    previous = {}
    report["test_temp_disk_sampled_peak_bytes"] = 0
    try:
        report["runtime_version"] = preflight(lab, lock)
        with events.open("w") as log, tempfile.TemporaryDirectory(prefix="cn-r0-", dir="/tmp") as scratch:
            env["TMPDIR"] = scratch
            command = [
                "/usr/bin/time", "-o", str(usage), "-f",
                '{"process_max_rss_kib": %M, "user_cpu_seconds": %U, "system_cpu_seconds": %S, "file_system_outputs": %O}',
                "go", "test", "-tags=integration", "-count=1", "-timeout=7m", "-json",
                "-run", "^(" + "|".join(required) + ")$", "./internal/testkit",
            ]
            with subprocess.Popen(command, stdout=log, env=env, start_new_session=True) as proc:
                try:
                    while proc.poll() is None:
                        report["test_temp_disk_sampled_peak_bytes"] = max(
                            report["test_temp_disk_sampled_peak_bytes"], temporary_bytes(scratch)
                        )
                        if lab != "k3s":
                            try:
                                sample_docker(label, lab, peers, previous)
                            except (OSError, subprocess.SubprocessError, ValueError, KeyError) as err:
                                # Let the test's cleanup finish even when metrics collection fails.
                                report["sampling_error"] = str(err)
                        time.sleep(0.5)
                finally:
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGTERM)
                        try:
                            proc.wait(timeout=100)
                        except subprocess.TimeoutExpired:
                            os.killpg(proc.pid, signal.SIGKILL)
            if proc.returncode:
                raise RuntimeError(f"{lab}: 시험 종료 코드 {proc.returncode}")
        passed_tests(events, required)
        report.update(json.loads(usage.read_text()))
        if "sampling_error" in report:
            raise RuntimeError(f"{lab}: {report['sampling_error']}")
        if lab != "k3s" and len(peers) != {"postgres": 1, "dind": 6}[lab]:
            raise RuntimeError(f"{lab}: 컨테이너 자원 계측 누락")
        if any(not peak["anonymous_rss_bytes"] or not peak["cpu_usec"] or not peak["volume_bytes"] for peak in peers.values()):
            raise RuntimeError(f"{lab}: 컨테이너 자원 계측값 없음")
        report["passed_tests"] = list(required)
    finally:
        report["elapsed_seconds"] = round(time.monotonic() - started, 3)
        report["container_sampled_peaks"] = peers
        report["remaining"] = residue(lab, label)
        if any(report["remaining"].values()):
            raise RuntimeError(f"{lab}: 시험 자원 잔여 {report['remaining']}")


def main(evidence, labs):
    lock = pins()
    evidence = Path(evidence)
    for lab in labs:
        gate = "cn-r0b2-" + uuid.uuid4().hex
        report = {"run": gate, "lab": lab, "status": "failed"}
        images = {"postgres": ("postgres",), "dind": ("docker", "busybox"), "k3s": ()}[lab]
        report["images"] = ["@".join(lock["image", name][:2]) for name in images]
        try:
            execute(lab, evidence, gate, lock, report)
            report["status"] = "passed"
        finally:
            report_file = evidence / f"{lab}.lab.json"
            report_file.write_text(json.dumps(report, indent=2) + "\n")
            print(f"{lab}: {report['status']} ({report_file})", flush=True)


def interrupted(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        if sys.argv[1] == "--preflight":
            lock = pins()
            for lab in sys.argv[2:]:
                print(f"{lab}: {preflight(lab, lock)}")
        else:
            main(sys.argv[1], sys.argv[2:])
    except (RuntimeError, OSError, subprocess.SubprocessError) as err:
        sys.exit(str(err))
