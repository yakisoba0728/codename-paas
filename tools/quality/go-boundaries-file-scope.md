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

## 청사진 반영을 기다리는 등록

아래 등록은 [검사기 사본](testdata/blueprint/go-boundaries.py)에만 있다. 12 청사진 §8.1의 시스템 호출 범주 표와 `verification/go-boundaries.py`에는 아직 없으므로 `db/migrations/sync-blueprint check "$BLUEPRINT_DIR" go-boundaries`는 이 차이를 보고한다. 설계가 반영하면 사본을 다시 동기화한다.

| 범주 | 경로와 기호 | 유지할 동작 | 설계 근거 |
|---|---|---|---|
| 파일 | `internal/cp/bootstrap/secret_keys_unix.go`, 시험 `internal/cp/bootstrap/secret_keys_test.go` | 키 파일을 `O_NONBLOCK`·`O_NOFOLLOW`로 열고, 키 폴더에 `Flock(LOCK_EX \| LOCK_NB)`를 걸어 회전·설정·백업의 키 파일 작업을 직렬화한다. 시험은 `Stat_t`와 `Mkfifo`로 소유·링크·FIFO 거부를 확인한다. | 12 청사진 §8.1의 경로·소유·심볼릭 링크 검증과 `O_NONBLOCK` 규칙, §8.2의 CP 비밀 키 파일. |
| 파일 | `internal/platform/update/store.go` | 업그레이드 상태 폴더에 `Flock(LOCK_EX \| LOCK_NB)`를 걸어 한 번에 한 업그레이드만 진행한다. | 02 아키텍처 §10.2 호스트 업그레이드, 12 청사진 §8.3 로컬 업그레이드. |
| 파일 | `internal/adapters/buildkit/disk_linux.go` | `Statfs`로 빌더 호스트의 여유 공간을 읽어, 빌드 하나의 최대 사용량보다 적으면 시작 전에 거부한다. | D-019 해석(2026-12-03, 빌더의 제품 연결) 「디스크」 항, 02 아키텍처 §8.1의 빌더 디스크 한도 분리. |
| 파일·소켓·넷링크 | `internal/adapters/buildkit/netfilter_linux.go`. 넷링크 기호는 `SockaddrNetlink`, `ParseNetlinkMessage`, `Poll`, `PollFd`와 `NETLINK_`·`NFNL`·`NLMSG_`·`POLL` 상수다. | nf_tables 넷링크 그룹을 구독해 규칙 변경 사건마다 둘째 격리 층을 다시 확인한다. 유실(`NLMSG_OVERRUN`, `ENOBUFS`)은 구독 유실로 처리한다. 원시 넷링크 소켓은 이 파일 밖에서 쓰지 않는다. | 02 아키텍처 §8.1 「엔진·방화벽 재적재 이벤트 때 확인」, D-019 해석(2026-12-03) 「알림 원천」 항의 nf_tables 넷링크 규칙 변경 사건. |
| 프로세스 정리 | `internal/platform/execargv/process_unix.go`의 `Credential` | root 키 회전 도구가 도우미 명령을 API 역할 UID와 그 그룹으로 실행한다. UID·GID·보조 그룹 0은 거부한다. | D-010 2항(프로세스마다 UID 분리), 12 청사진 §10.1의 역할별 IPC 승인 UID 제한. |
| HTTP·상수 | `test/e2e/revisionfixture/main.go` | E2E 워크로드 증인이 픽스처 프로토콜만 서빙하고 `SIGTERM`으로 종료한다. 송신 HTTP 예외는 없다. | 12 청사진 E2E-13 워크로드 증인. |
