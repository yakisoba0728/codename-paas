"""Exercise the live k3s lock protocol with independent processes and fake resources."""

from contextlib import contextmanager
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from host_k3s_lock import lock_path, prepared_host


def worker(run_id, version):
    root = lock_path().parent
    prerequisite = root / "shared-prerequisite"
    resource = root / run_id

    def install(_fd):
        prerequisite.write_text(version)

    with prepared_host(run_id, lambda: prerequisite.exists() and prerequisite.read_text() == version, install):
        resource.mkdir()
        try:
            print("준비", flush=True)
            assert sys.stdin.readline() == "정리\n"
            assert prerequisite.read_text() == version
        finally:
            resource.rmdir()


class HostK3sLockTest(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(directory)
        self.env = dict(os.environ, CODENAME_LAB_LOCK_DIR=directory, CODENAME_LAB_LOCK_TIMEOUT="8")

    @contextmanager
    def run_lab(self, name, version="v1", *, timeout="8", **kwargs):
        with subprocess.Popen(
            [sys.executable, "-I", __file__, "worker", name, version],
            env=dict(self.env, CODENAME_LAB_LOCK_TIMEOUT=timeout), text=True,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, **kwargs,
        ) as proc:
            try:
                yield proc
            finally:
                if proc.poll() is None:
                    proc.kill()

    def ready(self, proc):
        self.assertTrue(select.select([proc.stdout], [], [], 7)[0], "실행이 공유 잠금을 얻지 못했습니다.")
        self.assertEqual(proc.stdout.readline(), "준비\n")

    def finish(self, proc):
        proc.stdin.write("정리\n")
        proc.stdin.flush()
        self.assertEqual(proc.wait(timeout=5), 0)

    def test_concurrent_runs_cleanup_only_owned_resources(self):
        with self.run_lab("run-a") as first, self.run_lab("run-b") as second:
            self.ready(first)
            self.ready(second)
            self.assertTrue((self.root / "run-a").is_dir())
            self.assertTrue((self.root / "run-b").is_dir())
            lock = self.root / "codename-k3s-host.lock"
            self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o666)
            # A separate checkout's writer uses the same lock inode as both readers.
            writer = subprocess.run(["flock", "-n", "-x", lock, "true"], check=False)
            self.assertEqual(writer.returncode, 1, "공유 실행 중 단독 변경을 허용했습니다.")
            self.finish(first)
            self.assertFalse((self.root / "run-a").exists())
            self.assertTrue((self.root / "run-b").is_dir())
            self.finish(second)
        self.assertFalse((self.root / "run-b").exists())
        self.assertEqual((self.root / "shared-prerequisite").read_text(), "v1")

    def test_prerequisite_change_waits_for_all_shared_holders(self):
        with self.run_lab("run-a") as first, self.run_lab("run-b") as second:
            self.ready(first)
            self.ready(second)
            with self.run_lab("upgrade", "v2") as writer:
                self.assertFalse(select.select([writer.stdout], [], [], 0.6)[0])
                self.assertEqual((self.root / "shared-prerequisite").read_text(), "v1")
                self.finish(first)
                self.assertFalse(select.select([writer.stdout], [], [], 0.6)[0])
                self.finish(second)
                self.ready(writer)
                self.assertEqual((self.root / "shared-prerequisite").read_text(), "v2")
                self.finish(writer)

    def test_timeout_reports_active_holder(self):
        with self.run_lab("run-a") as first:
            self.ready(first)
            with self.run_lab("upgrade", "v2", timeout="1", stderr=subprocess.PIPE) as writer:
                _, error = writer.communicate(timeout=5)
                self.assertEqual(writer.returncode, 1)
                self.assertIn("k3s 호스트 잠금 대기 시간 초과", error)
                self.assertIn(f"PID={first.pid} RUN_ID=run-a", error)
            self.finish(first)

    def test_timeout_reports_external_flock_pid(self):
        lock = self.root / "codename-k3s-host.lock"
        lock.touch()
        lock.chmod(0o666)
        with subprocess.Popen(
            ["flock", "-x", lock, sys.executable, "-u", "-c", 'print("준비"); input()'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        ) as external:
            try:
                self.ready(external)
                with self.run_lab("run-a", timeout="1", stderr=subprocess.PIPE) as reader:
                    _, error = reader.communicate(timeout=5)
                    self.assertEqual(reader.returncode, 1)
                    self.assertIn(f"PID={external.pid} (실행 ID 기록 없음)", error)
            finally:
                if external.poll() is None:
                    external.stdin.write("\n")
                    external.stdin.flush()


if __name__ == "__main__":
    if sys.argv[1:2] == ["worker"]:
        try:
            worker(*sys.argv[2:])
        except RuntimeError as error:
            sys.exit(str(error))
    else:
        unittest.main()
