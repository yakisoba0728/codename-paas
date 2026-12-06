"""Run the IR-0 live labs and archive scoped Linux resource measurements."""

from contextlib import contextmanager, nullcontext
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid


# Isolated mode omits the script directory, even for checked-in siblings.
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from host_k3s_lock import host_lock
from lab_resources import DOCKER, KUBECONFIG, cgroup_stats, output, pins, preflight, residue, sample_docker, temporary_bytes

LABS = {
    "postgres": ("CODENAME_TEST_POSTGRES", ("TestPostgres_Bundle", "TestDocker_CanceledProvisioning", "TestLiveImagePins")),
    "dind": ("CODENAME_TEST_DIND", ("TestDinD_IndependentDaemons", "TestDinDOptions")),
    "k3s": ("CODENAME_TEST_K3S", ("TestK3s_NamespaceBoundary",)),
}
K3S_TEST = "TestK3s_NamespaceBoundary"


def stop_diagnostic(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()


@contextmanager
def postgres_logs(path, label, since):
    """Read the owned container's logs before the Go fixture removes it, even if it exits between samples."""
    stopped = threading.Event()
    with path.open("w") as trace, subprocess.Popen(
        [*DOCKER, "events", "--since", since, "--filter", f"label={label}", "--filter", "type=container",
         "--filter", "event=start", "--format", "{{.Actor.ID}}"],
        text=True, stdout=subprocess.PIPE, stderr=trace,
    ) as events:
        def capture():
            container = events.stdout.readline().strip()
            if not container:
                return
            try:
                target = '연결 대상={{json .NetworkSettings.Ports}}'
                subprocess.run([*DOCKER, "inspect", "--format", target, container], timeout=3,
                               stdout=trace, stderr=subprocess.STDOUT, check=False)
                with subprocess.Popen([*DOCKER, "logs", "--follow", "--tail", "80", container],
                                      stdout=trace, stderr=subprocess.STDOUT) as logs:
                    while not stopped.wait(0.1) and logs.poll() is None:
                        pass
                    stop_diagnostic(logs)
            except (OSError, subprocess.SubprocessError) as err:
                print(f"PostgreSQL 컨테이너 진단 오류 {err}", file=trace, flush=True)

        reader = threading.Thread(target=capture)
        reader.start()
        try:
            yield
        finally:
            stopped.set()
            stop_diagnostic(events)
            reader.join()


def postgres_failure(evidence, label, since, report):
    print(f"postgres: 시험 종료 코드 {report.get('test_exit_code', '미실행')}, "
          f"원인 {report.get('error', '계측 또는 정리 중 실패')}", file=sys.stderr, flush=True)
    for name in ("postgres.test.jsonl", "postgres.container.log"):
        path = evidence / name
        if path.exists():
            lines = path.read_text(errors="replace").splitlines()
            print(f"{name} 마지막 {min(len(lines), 80)}줄", *lines[-80:], sep="\n", file=sys.stderr, flush=True)
    try:
        history = output(*DOCKER, "events", "--since", since, "--until", str(time.time()),
                         "--filter", f"label={label}", "--filter", "type=container",
                         "--format", '{{.Action}} {{.Actor.Attributes.name}} {{.Actor.Attributes.exitCode}}')
        print("PostgreSQL 컨테이너 이벤트 (동작, 이름, 종료 코드)", history or "관측된 이벤트 없음",
              sep="\n", file=sys.stderr, flush=True)
    except (OSError, subprocess.SubprocessError) as err:
        print(f"PostgreSQL 컨테이너 이벤트 조회 실패 {err}", file=sys.stderr, flush=True)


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


def execute(lab, evidence, gate, lock, report, since):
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
            sample_dir = Path(scratch) / "dind-samples"
            if lab == "dind":
                sample_dir.mkdir()
                env["CODENAME_CI_DIND_SAMPLE_DIR"] = str(sample_dir)
            binary = Path(build) / "lab.test"
            compile_started = time.monotonic()
            subprocess.run(["go", "test", "-tags=integration", "-c", "-o", binary, "./internal/testkit"],
                           check=True, timeout=420)
            report["compile_seconds"] = round(time.monotonic() - compile_started, 3)
            k3s_pid = None
            if lab == "k3s":
                k3s_pid = int(os.environ.get("CODENAME_CI_K3S_PID") or output("pgrep", "-xo", "k3s-server"))
                if k3s_pid <= 0:
                    raise RuntimeError("k3s 서버 PID가 올바르지 않습니다.")
            server_before = cgroup_stats(k3s_pid) if k3s_pid else None
            command = [
                "go", "tool", "test2json", "-p", "github.com/codename-dev/codename/internal/testkit", "-t",
                "/usr/bin/time", "-o", str(usage), "-f",
                '{"process_max_rss_kib": %M, "user_cpu_seconds": %U, "system_cpu_seconds": %S, "file_system_outputs": %O}',
                binary, "-test.v=test2json", "-test.count=1", "-test.timeout=7m",
                "-test.run", "^(" + "|".join(required) + ")$",
            ]
            test_started = time.monotonic()
            diagnostics = postgres_logs(evidence / "postgres.container.log", label, since) if lab == "postgres" else nullcontext()
            with diagnostics, subprocess.Popen(command, stdout=log, env=env, cwd="internal/testkit",
                                               start_new_session=True) as proc:
                try:
                    while proc.poll() is None:
                        report["test_temp_disk_sampled_peak_bytes"] = max(
                            report["test_temp_disk_sampled_peak_bytes"], temporary_bytes(scratch)
                        )
                        if lab != "k3s":
                            try:
                                sample_docker(label, (lab,), peers, previous)
                                if lab == "dind":
                                    for node, peak in peers.items():
                                        if complete_sample(peak):
                                            (sample_dir / node).touch(exist_ok=True)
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
            report["test_seconds"] = round(time.monotonic() - test_started, 3)
            report["test_exit_code"] = proc.returncode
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
        if incomplete := {container: peak for container, peak in peers.items() if not complete_sample(peak)}:
            raise RuntimeError(f"{lab}: 컨테이너 자원 계측값 없음 {incomplete}")
        report["passed_tests"] = list(required)
    finally:
        report["elapsed_seconds"] = round(time.monotonic() - started, 3)
        report["container_sampled_peaks"] = peers
        report["remaining"] = residue(lab, label)
        if any(report["remaining"].values()):
            raise RuntimeError(f"{lab}: 시험 자원 잔여 {report['remaining']}")


def complete_sample(peak):
    return all(peak[key] > 0 for key in ("anonymous_rss_bytes", "cpu_usec", "volume_bytes"))


def main(evidence, labs):
    lock = pins()
    evidence = Path(evidence).resolve()
    for lab in labs:
        gate = "cn-r0v2-" + uuid.uuid4().hex
        since = str(time.time())
        label = f"codename.example/ir0-gate={gate}"
        report = {"run": gate, "lab": lab, "status": "failed"}
        images = {"postgres": ("postgres",), "dind": ("docker", "busybox"), "k3s": ()}[lab]
        report["images"] = ["@".join(lock["image", name][:2]) for name in images]
        try:
            with host_lock(gate) if lab == "k3s" else nullcontext():
                execute(lab, evidence, gate, lock, report, since)
            report["status"] = "passed"
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as err:
            report["error"] = str(err)
            if lab == "postgres":
                postgres_failure(evidence, label, since, report)
            raise
        finally:
            report_file = evidence / f"{lab}.lab.json"
            report_file.write_text(json.dumps(report, indent=2) + "\n")
            print(f"{lab}: {report['status']} ({report_file})", flush=True)
            if lab == "postgres" and report["status"] == "passed":
                (evidence / "postgres.container.log").unlink(missing_ok=True)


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
