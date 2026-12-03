"""Test the Unix peer boundary and key permissions under distinct non-root UIDs."""

from pathlib import Path
import os
import subprocess
from tempfile import TemporaryDirectory
import time
import uuid


IMAGE = "docker.io/library/postgres:18.7@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328"


def run(*argv, check=True):
    return subprocess.run(argv, check=check, timeout=90)


def main():
    signer_uid, group = os.geteuid(), os.getegid()
    if signer_uid == 0:
        raise SystemExit("비root UID가 필요합니다")
    worker_uid, api_uid, gateway_uid = [uid for uid in range(21001, 21005) if uid != signer_uid][:3]
    with TemporaryDirectory(prefix="cn-r2d-") as directory:
        root = Path(directory)
        root.chmod(0o755)
        binary = root / "peer.test"
        run("go", "test", "-c", "-o", binary, "./internal/transport/cpipc")
        binary.chmod(0o755)
        socket = root / "socket"
        socket.mkdir()
        socket.chmod(0o2750)
        keys = root / "keys"
        keys.mkdir(mode=0o700)
        key = keys / "work.seed"
        key.write_bytes(os.urandom(32))
        key.chmod(0o400)

        name = f"cn-r2d-peer-{uuid.uuid4().hex}"
        base = ("docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--group-add", str(group))

        def probe(mode, user, peer, *options):
            run(*base, *options, "--user", f"{user}:{user}", "-v", f"{root}:/fixture",
                "-e", f"CN_R2D_IPC_PROBE={mode}", "-e", f"CN_R2D_PEER_UID={peer}",
                "--entrypoint", "/fixture/peer.test", IMAGE, "-test.run=^TestPeerProcess$", "-test.timeout=45s")

        try:
            probe("serve", signer_uid, worker_uid, "-d", "--name", name)
            until = time.monotonic() + 10
            while not (socket / "work.sock").is_socket():
                if time.monotonic() > until:
                    raise RuntimeError("서명 IPC 시험 서버 시작 시간 초과")
                time.sleep(0.05)
            probe("allowed", worker_uid, signer_uid)
            probe("wrong-client", api_uid, signer_uid)
            probe("wrong-server", worker_uid, api_uid)
            for uid in (signer_uid, worker_uid, api_uid, gateway_uid):
                result = run(*base, "--user", f"{uid}:{uid}", "-v", f"{keys}:/keys:ro",
                             "--entrypoint", "/usr/bin/test", IMAGE, "-r", "/keys/work.seed", check=False)
                if result.returncode != (0 if uid == signer_uid else 1):
                    raise RuntimeError(f"키 파일 읽기 권한 판정 불일치 (UID {uid})")
        finally:
            subprocess.run(("docker", "rm", "-f", name), capture_output=True, check=False, timeout=15)
        print("서명 IPC 양방향 UID 검사와 키 파일 4역할 접근 판정 통과")


if __name__ == "__main__":
    main()
