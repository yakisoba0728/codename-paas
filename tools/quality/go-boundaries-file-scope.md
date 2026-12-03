# 청사진 시스템 호출 파일 범주 등록안

12 청사진 §8.1의 `파일` 범주에 아래 네 파일을 경로 단위로 등록한다. 구현의 기존 파일 보호와 잠금 정책을 유지하기 위한 등록이다. 네 경로의 등록과 BP5-005·006 검사기 수정은 [go-boundaries-file-scope.patch](go-boundaries-file-scope.patch)에 있다. 이 패치는 B.13.2의 변경을 재현한다.

| 파일 | 유지할 보호 동작 | 설계 근거 |
|---|---|---|
| `internal/agent/secretfiles/volume.go` | `Statfs`로 tmpfs를 확인하고 대체 디렉터리의 유효 UID와 0700을 검사한다. 호환 파일은 공용 도우미의 `Lstat`·`SameFile` 검사로 링크와 다른 파일로의 교체를 거부한다. `O_NONBLOCK`은 검사와 열기 사이에 FIFO로 바뀌어도 대기하지 않게 한다. | 03 보안 §6.2 주입 모드와 SEC-REQ-009의 런타임 주입 행. 12 청사진 §8.1의 경로·소유·심볼릭 링크 검증. |
| `internal/agent/spool/snapshot.go` | 스풀 디렉터리에 `Flock(LOCK_EX \| LOCK_NB)`를 적용한다. 한 프로세스만 스냅샷을 갱신하고 프로세스 종료 시 디스크립터의 잠금이 해제된다. | 12 청사진 IR-5 D ‘관측·알림’ 행의 스풀 gap·복구, 03 보안 SEC-REQ-026의 스풀 자원 격리 행. |
| `internal/platform/config/flags_unix.go` | `Lstat`·`SameFile` 검사로 설정 경로의 링크와 다른 파일로의 교체를 거부한다. `O_NONBLOCK`은 검사와 열기 사이의 FIFO 교체에 대비한다. 파일 크기·모드·소유권 검사는 열린 파일에도 적용한다. | 12 청사진 ‘타입 설정’ 행의 알려진 키·기본값·범위·파일 권한, §8.1의 경로 검증. |
| `internal/platform/validate/owner_unix.go` | `Stat_t.Uid`를 참조해 root 또는 유효 사용자 소유 여부를 검사한다. 설정과 승인된 실행 파일·디렉터리, Docker·백업의 경로 검증에서 재사용한다. | 12 청사진 ‘타입 설정’ 행의 파일 권한, §8.1의 경로 소유 및 신뢰한 실행 디렉터리 검증. |

B.13.3 반영판은 `db/migrations/sync-blueprint sync "$BLUEPRINT_DIR" go-boundaries`로 [검사기 사본](testdata/blueprint/go-boundaries.py)을 갱신한다. `make lint`와 PR 게이트는 이 검사기를 백엔드의 고정 린트 도구로 실행한다. 수동 대조에는 두 도구를 `PATH`에 두고 `python3 -I tools/quality/testdata/blueprint/go-boundaries.py .`를 실행한다. 검사기는 Go 의존 그래프와 arch-lint deep scan에 `-tags=integration`을 적용한다.

연결 규칙은 `net.Dialer`·`tls.Dialer` 타입과 `Dial*` 메서드를 검사한다. 패킷 규칙에는 `net.ListenMulticastUDP`를 포함한다. `internal/transport/egress/management`는 관리 HTTPS의 TCP 연결기이며, `internal/client/rest`만 가져온다.

패킷 리스너 규칙은 인터페이스를 포함한 `ListenPacket` 메서드 선택을 잡는다. 리플렉션에서 문자열로 메서드 이름을 넘기는 경우는 이 규칙의 검사 범위 밖이다.
