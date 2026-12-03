"""Check directories used by the migration executable policy."""

import os
from pathlib import Path
import shlex
import stat
import sys


def check(path):
    directory = path.resolve()
    for ancestor in (directory, *directory.parents):
        try:
            info = ancestor.stat()
        except FileNotFoundError:
            # The gate creates directories with umask 022.
            continue
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()):
            print(f"실행 경로 {directory}: {ancestor}는 root 또는 실행 사용자 소유 디렉터리여야 합니다.",
                  file=sys.stderr)
            return False
        if info.st_mode & 0o022 and (ancestor == directory or not info.st_mode & stat.S_ISVTX):
            mode = stat.S_IMODE(info.st_mode)
            fix = f"chmod go-w -- {shlex.quote(str(ancestor))}"
            print(f"실행 경로 {directory}: {ancestor}의 권한 {mode:04o}에 그룹/기타 쓰기가 있습니다. "
                  f"권한 수정 명령 {fix}. 또는 쓰기 제한된 경로에 체크아웃하세요.", file=sys.stderr)
            return False
    return True


if __name__ == "__main__":
    sys.exit(0 if all(check(Path(path)) for path in sys.argv[1:]) else 2)
