"""Check directories used by the migration executable policy."""

import os
from pathlib import Path
import shlex
import stat
import sys


def check(paths):
    failures = set()
    writable = {}
    for path in paths:
        directory = path.resolve()
        for ancestor in (directory, *directory.parents):
            try:
                info = ancestor.stat()
            except FileNotFoundError:
                # The gate creates directories with umask 022.
                continue
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()):
                failures.add(ancestor)
            if stat.S_ISDIR(info.st_mode) and info.st_mode & 0o022:
                if ancestor == directory or not info.st_mode & stat.S_ISVTX:
                    writable[ancestor] = stat.S_IMODE(info.st_mode)

    for ancestor in sorted(failures):
        print(f"실행 경로 {ancestor}: root 또는 실행 사용자 소유 디렉터리여야 합니다.", file=sys.stderr)
    for ancestor, mode in writable.items():
        print(f"실행 경로 {ancestor}: 권한 {mode:04o}에 그룹/기타 쓰기가 있습니다.", file=sys.stderr)
    if writable:
        fix = shlex.join(["chmod", "go-w", "--", *map(str, writable)])
        print(f"권한 수정 명령 {fix}\n또는 쓰기 제한된 경로에 체크아웃하세요.", file=sys.stderr)
    return 2 if failures or writable else 0


if __name__ == "__main__":
    sys.exit(check(map(Path, sys.argv[1:])))
