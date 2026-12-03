"""Coordinate host k3s users across checkouts with Linux flock."""

from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import stat
import tempfile
import time


def lock_path():
    return Path(os.environ.get("CODENAME_LAB_LOCK_DIR") or "/tmp") / "codename-k3s-host.lock"


@contextmanager
def lock_file(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        mask = os.umask(0)
        try:
            try:
                fd = os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o666)
            except FileExistsError:
                fd = os.open(path, flags)
        finally:
            os.umask(mask)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o666:
            raise RuntimeError(f"k3s 잠금 파일은 권한 0666의 일반 파일이어야 합니다. {path}")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def holder(path, run_id, mode):
    # Each process has its own sidecar so shared holders cannot overwrite one another.
    with tempfile.NamedTemporaryFile(prefix=f"{path.name}.holder.", dir=path.parent) as entry:
        fcntl.flock(entry, fcntl.LOCK_EX)
        os.fchmod(entry.fileno(), 0o644)
        entry.write(f"PID={os.getpid()} RUN_ID={run_id} 모드={mode}\n".encode())
        entry.flush()
        yield


def holders(path):
    active = []
    for entry in sorted(path.parent.glob(f"{path.name}.holder.*")):
        try:
            with os.fdopen(os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as info:
                if not stat.S_ISREG(os.fstat(info.fileno()).st_mode):
                    continue
                try:
                    fcntl.flock(info, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    active.append(info.read(512).decode(errors="replace").strip())
        except OSError:
            # The holder can exit while diagnostics are being collected.
            continue
    if recorded := ", ".join(filter(None, active)):
        return recorded
    # External flock callers hold the same inode without creating a sidecar.
    try:
        info = path.stat(follow_symlinks=False)
        key = (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
        for line in Path("/proc/locks").read_text().splitlines():
            fields = line.split()
            if len(fields) < 6 or fields[1] != "FLOCK":
                continue
            major, minor, inode = fields[5].split(":")
            if (int(major, 16), int(minor, 16), int(inode)) == key and int(fields[4]) > 0:
                active.append(f"PID={fields[4]} (실행 ID 기록 없음)")
    except (OSError, ValueError):
        pass
    return ", ".join(filter(None, active)) or "확인할 수 없음"


def deadline():
    seconds = int(os.environ.get("CODENAME_LAB_LOCK_TIMEOUT", "600"))
    if seconds <= 0:
        raise ValueError("CODENAME_LAB_LOCK_TIMEOUT은 양의 초 단위 정수여야 합니다.")
    return time.monotonic() + seconds


def pause(path, run_id, end):
    remaining = end - time.monotonic()
    if remaining <= 0:
        raise RuntimeError(f"k3s 호스트 잠금 대기 시간 초과 ({path}, 요청 RUN_ID={run_id}). 보유자 {holders(path)}")
    time.sleep(min(0.1, remaining))


@contextmanager
def host_lock(run_id, mode="공유", *, end=None, wait=True):
    path = lock_path()
    if end is None:
        end = deadline()
    operation = fcntl.LOCK_EX if mode == "단독" else fcntl.LOCK_SH
    with lock_file(path) as fd:
        while True:
            try:
                fcntl.flock(fd, operation | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not wait:
                    yield None
                    return
                pause(path, run_id, end)
        with holder(path, run_id, mode):
            yield fd


@contextmanager
def prepared_host(run_id, ready, install):
    """Recheck under the appropriate lock without upgrading a held shared lock."""
    end = deadline()
    while True:
        with host_lock(run_id, end=end) as fd:
            if ready():
                yield fd
                return
        with host_lock(run_id, "단독", end=end, wait=False) as fd:
            if fd is not None and not ready():
                install(fd)
                if not ready():
                    raise RuntimeError("설치 후 k3s 공유 사전 요건의 버전 또는 준비 상태를 확인할 수 없습니다.")
        # Retry shared acquisition so readers that saw missing prerequisites can
        # start together once the writer exits.
        pause(lock_path(), run_id, end)
