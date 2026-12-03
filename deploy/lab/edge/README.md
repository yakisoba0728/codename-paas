# 에지와 Docker 실기 시험

`deploy/lab/edge/run.sh`는 Traefik File provider에서 CT-HC-01을 실행한다. 기본 HTTP 준비 판정은 200–499이고, 명시 HTTP 경로는 200–399를 요구한다. 에지 에이전트는 리다이렉트를 따라가지 않고 승인된 백엔드만 활성 설정에 넣는다. `CODENAME_IT_RUN_ID`로 시험 자원 접두사를 지정할 수 있다.

`CODENAME_TEST_DIND=1 TESTCONTAINERS_RYUK_DISABLED=true go test -race -tags=integration ./test/integration/docker`는 서로 다른 두 DinD 실행기에서 만든 워크로드에 Traefik으로 요청을 보낸다. 시험용 중계기는 공통 사설 브리지에서 받은 TCP 연결을 자기 노드의 격리 앱 브리지로 전달한다. 운영 환경의 사설 업링크와 피어 허용 목록은 별도로 구성해야 한다.

## 제한된 워크로드 하드닝 기준

| 항목 | Docker | Kubernetes 기준 |
|---|---|---|
| 실행 UID/GID | 10000/10000 | 10000/10000 |
| 루트 파일시스템 | 읽기 전용 | 읽기 전용 |
| 권한 상승과 Linux capability | `no-new-privileges`, 모든 capability 제거 | `allowPrivilegeEscalation: false`, 모든 capability 제거 |
| 쓰기 가능 경로 | 승인된 관리 named volume | 알파에서 고정·독점 writer 볼륨은 비지원 |
| 워크로드 자격 증명 | Docker 소켓과 호스트 경로를 마운트하지 않음 | 제한된 워크로드 ServiceAccount, 자동 토큰 마운트 비활성 |

Docker 실행기들은 같은 Unix 소켓과 서비스 계정의 상태 디렉터리를 공유한다. 상태 디렉터리의 펜스 기록은 컨테이너 은퇴 뒤에도 남는다. `journalPath`를 구성한 노드는 SQLite 완료 영수증과 같은 트랜잭션에서 기록된 마지막 성공 단계로 슬롯을 관측한다.
