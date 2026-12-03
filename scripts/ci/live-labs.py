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
K3S_TEST = "TestK3s_NamespaceBoundary"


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


def sample_docker(label, lab, peers, previous):
    ids = output(*DOCKER, "ps", "--filter", f"label={label}", "--no-trunc", "-q").splitlines()
    for container in ids:
        try:
            pid = output(*DOCKER, "inspect", "--format", "{{.State.Pid}}", container)
            stats = cgroup_stats(pid)
            cpu = stats["cpu_usec"]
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
        peaks = peers.setdefault(container, {"cpu_sampled_peak_millicores": 0})
        now = time.monotonic()
        earlier, earlier_cpu = previous.get(container, (now, cpu))
        previous[container] = now, cpu
        if now > earlier:
            rate = round((cpu - earlier_cpu) / ((now - earlier) * 1000))
            peaks["cpu_sampled_peak_millicores"] = max(peaks["cpu_sampled_peak_millicores"], rate)
        for key, value in {**stats, "rootfs_bytes": rootfs, "volume_bytes": volume}.items():
            peaks[key] = max(peaks.get(key, 0), value)


def temporary_bytes(directory):
    blocks = 0
    for root, _, files in os.walk(directory):
        for name in files:
            try:
                blocks += (Path(root) / name).lstat().st_blocks
            except FileNotFoundError:
                continue
    return blocks * 512


def passed_tests(path, required, gate):
    passed = set()
    skipped = set()
    probe = []
    forbidden = []
    with path.open() as events:
        for line in events:
            event = json.loads(line)
            test = event.get("Test")
            if event.get("Action") == "pass":
                passed.add(test)
            if event.get("Action") == "skip":
                skipped.add(test or "<package>")
            if test == K3S_TEST and (log := event.get("Output")):
                if "IR0_K3S_ROUND_TRIP " in log:
                    probe.append(log.split("IR0_K3S_ROUND_TRIP ", 1)[1].split())
                if "IR0_K3S_FORBIDDEN " in log:
                    forbidden.append(log.split("IR0_K3S_FORBIDDEN ", 1)[1].strip())
    missing = set(required) - passed
    if missing or skipped:
        raise RuntimeError(f"필수 시험 미통과 {sorted(missing)}, 건너뛴 시험 {sorted(skipped)}")
    if K3S_TEST not in required:
        return {}
    expected = ["cross-namespace-configmaps", "namespaces", "secrets"]
    if sorted(forbidden) != expected or len(probe) != 1 or len(probe[0]) != 4:
        raise RuntimeError("k3s 네임스페이스 경계 시험의 실제 API 증거 누락")
    run, namespace, namespace_uid, config_map_uid = probe[0]
    if (run != gate or not namespace.startswith("cn-r0b2-")
            or not all(uuid.UUID(uid).int for uid in (namespace_uid, config_map_uid))):
        raise RuntimeError("k3s 네임스페이스 경계 UID 또는 게이트 ID 불일치")
    return {"namespace": namespace, "namespace_uid": namespace_uid,
            "config_map_uid": config_map_uid, "forbidden": forbidden}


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
        with (events.open("w") as log, tempfile.TemporaryDirectory(prefix=gate + "-", dir="/tmp") as build,
              tempfile.TemporaryDirectory(prefix=gate + "-", dir="/tmp") as scratch):
            env["TMPDIR"] = scratch
            binary = Path(build) / "lab.test"
            subprocess.run(["go", "test", "-tags=integration", "-c", "-o", binary, "./internal/testkit"],
                           check=True, timeout=420)
            k3s_pid = output("pgrep", "-xo", "k3s-server") if lab == "k3s" else None
            server_before = cgroup_stats(k3s_pid) if k3s_pid else None
            command = [
                "go", "tool", "test2json", "-p", "github.com/codename-dev/codename/internal/testkit", "-t",
                "/usr/bin/time", "-o", str(usage), "-f",
                '{"process_max_rss_kib": %M, "user_cpu_seconds": %U, "system_cpu_seconds": %S, "file_system_outputs": %O}',
                binary, "-test.v=test2json", "-test.count=1", "-test.timeout=7m",
                "-test.run", "^(" + "|".join(required) + ")$",
            ]
            with subprocess.Popen(command, stdout=log, env=env, cwd="internal/testkit",
                                  start_new_session=True) as proc:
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
            if k3s_pid:
                report["k3s_server_cgroup"] = {"before": server_before, "after": cgroup_stats(k3s_pid)}
        proof = passed_tests(events, required, gate)
        if proof:
            report["namespace_boundary"] = proof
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
    evidence = Path(evidence).resolve()
    for lab in labs:
        gate = "cn-r0v2-" + uuid.uuid4().hex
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
    os.umask(0o022)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        if sys.argv[1] == "--preflight":
            lock = pins()
            for lab in sys.argv[2:]:
                print(f"{lab}: {preflight(lab, lock)}")
        else:
            main(sys.argv[1], sys.argv[2:])
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as err:
        sys.exit(str(err))
