# 종단 간 하네스

`make test-e2e`는 Linux 비루트 러너에서 CP 네 역할, CLI, 에이전트, stdio MCP를 빌드하고 실행한다. PostgreSQL, DinD, 호스트 k3s는 기존 통합 하네스를 사용한다. 이 패키지의 Go 조립기는 `integration` 태그로 빌드되고(`run.py`는 `integration,e2e`를 준다), 제품의 REST와 Traefik 구현을 독립 프로세스에서 구동한다. Docker는 로컬 소켓, 관리 리스너는 loopback, k3s 관측은 단기 ServiceAccount를 사용한다.

API 프로세스 시험은 기존 PostgreSQL 게이트를 재사용해 로컬 일회 승인, MFA, 작업 조회 권한과 감사 트랜잭션을 관측한다. 조립형 REST 경계는 인증 입력에 시험용 판단을 주입해 CLI 상태 응답과 미개방 조직 목록의 REST·CLI·MCP 오류 및 요청 ID를 비교한다. 실환경 부속 시험의 통과와 전체 여정의 통과는 별도 필드로 기록한다.

## E2E-25 여정

`e2e-25` 점검(`parity.py`)은 출시 `codename-server --role api`, `codename` CLI, `codename mcp serve`를 실제 프로세스로 띄운다. `TestServeControlPlane` 픽스처는 격리 PostgreSQL에 역할·마이그레이션·설치 행·일회 설정 토큰을 준비하고 API 입력 파일을 쓴다. 아직 REST로 열리지 않은 프로젝트·환경·앱·리비전·배치는 픽스처가 한 트랜잭션으로 시드한다.

여정은 다음 순서로 진행한다.

1. 유닉스 소켓 초기 승인, 로그인 MFA, 동작별 step-up으로 사람 세션과 AI 토큰 두 개를 발급한다.
2. 같은 입력으로 REST·CLI·MCP를 호출해 다음을 비교한다.
   - 응답 본문. MCP는 비신뢰 블록의 출처 레이블만 다를 수 있다.
   - 문제 코드와 상태, 서로 다른 요청 ID
   - 작업 수
   - 표면별 감사 행. 주체의 조직 안에서 판정한 요청은 허용과 거부(범위 밖 404, AI 정책 403·429, 계획 서비스의 거부) 모두 그 조직의 `audit_events`에, 다른 조직을 가리킨 요청은 `installation_audit`에만 남는다(D-061). 행마다 요청 주체(사용자 ID, 토큰 요청은 토큰 ID)가 있어야 한다(B.13.3).
3. 다음 단계를 차례로 확인한다.
   - 조회와 범위 밖 거부
   - 감사 위치: 조직 경로에서 범위 밖 대상과 없는 대상의 404 행은 받은 경로 ID 말고는 같다. 다른 조직 조회는 있든 없든 설치 감사에만 남는다. 신원 없는 401(헤더 없음, 형식 오류, 모르는 토큰)은 요청마다 행을 남기지 않는다. 리스너·사유별 1분 창의 요약 행 하나가 세 번의 시도를 세고 요청 주체는 없다. 이 행은 창이 닫히거나 API가 정상 종료하며 열린 창을 모두 쓸 때 생기므로, API 정상 종료 뒤에 판정한다(D-061 해석). 프로젝트 경계 토큰에는 `audit:read`를 발급하지 않는다
   - 보호 환경 배포 계획과 멱등 재생
   - 승인 없는 적용과 오래된 `If-Match`. CLI는 서버 호출 전에 로컬에서 거부한다.
   - 사람 승인·거부와 AI 자격의 승인 거부
   - 승인된 적용과 재생, 거부된 계획
   - 비보호 환경 되돌리기와 AI 동시 작업 상한
   - 조직 AI 쓰기 중지
   - 토큰 폐기. 폐기된 토큰의 10분 창에서 첫 401은 응답 전에 그 조직 감사에 한 행(건수 1)으로 남고 `listAudit`에 토큰 ID를 `actorRef`로 보인다. 같은 창의 나머지 두 번은 창이 닫히거나 API가 정상 종료할 때 나머지 행 하나(건수 2)로 더해진다. 한 창은 최대 2행이고 두 행 모두 토큰 ID를 주체로 남긴다(D-061 정정, AUDR-003)
4. API를 정상 종료한 뒤 다음을 확인한다(D-061 정정, AUDR-003).
   - 첫 프로세스의 집계 시작 행과 종료 행, 신원 없는 401 요약, 폐기 토큰 창의 나머지 행
   - 정상 종료 뒤 재기동한 프로세스는 집계 시작 행만 쓰고 유실 표지를 쓰지 않는다.
   - 그 프로세스에 신원 없는 401과 폐기 토큰의 401을 보낸 직후 SIGKILL하고 다시 기동한다. 폐기 토큰 401의 첫 사건 행(건수 1, 주체는 토큰)이 조직 감사에 남아 있고, 새 프로세스는 죽은 프로세스와 자신의 기동 시각을 담은 유실 표지를 집계 시작 행 앞에 쓴다.
   - 마지막 프로세스도 정상 종료하며 종료 행을 쓴다.
   API는 `started` 로그를 쓴 뒤에 집계를 시작할 수 있어, 재기동마다 설치 소켓의 응답 하나를 받은 다음 감사를 읽는다. 시작·종료·유실 표지 행의 동작 이름(`authenticationSummaryStarted`·`authenticationSummaryStopped`·`authenticationSummaryLossPossible`)은 REST 감사 배치의 구현을 따른다.

이 여정은 결정 D-063 4의 알파 읽기 전용 프로필(`--toolsets=read`)로 MCP를 실행한다. 여정은 MCP의 조회와 계획 검토를 REST·CLI와 비교하고, 쓰기 단계에서는 "쓰기 도구 비활성 확인"을 단언한다. 도구 목록의 모든 도구가 `readOnlyHint`이고 `app_deploy`·`release_rollback`·`plan_apply`가 없으며, 이름으로 직접 불러도 `-32602`·`E-MCP-001`로 거부되고 감사 행과 작업이 생기지 않아야 한다. 사람이 거부할 세 번째 배포 계획과 동시 작업 상한을 채우는 세 번째 되돌리기는 REST로 만든다. 여정 P-9(AI plan → apply)는 "미통과(읽기 전용)"로 남는다.

AI 쓰기 중지(`disableAI`·`enableAI`)는 사람 세션의 REST 요청이고, 재개에는 요청 본문에 결속한 step-up 증명이 필요하다. 결정 D-048 보강/정정에 따라 중지는 AI 쓰기만 멈춘다.
- 조직 정책 세대는 중지와 재개에서 그대로이고, 다른 세대를 준 중지는 `E-PLAN-003`이다.
- 중지 중에도 REST·CLI·MCP의 계획 조회는 성공한다. 아직 적용하지 않은 AI 계획은 `Stale`(`ai-disabled` 조건)로 보인다.
- 중지 중의 적용은 계획 상태보다 인가가 먼저라 `E-AI-001`이다. CLI도 검토 조회 뒤 서버에서 같은 거부를 받는다. 중지는 동시 작업 상한보다 먼저 판정된다.
- 재개해도 닫힌 AI 계획은 되살아나지 않는다. 그 계획의 적용은 REST·CLI 모두 `E-PLAN-003`이다.
- 중지 전에 만든 사람의 계획은 바뀌지 않는다.

중지와 겹친 계획 생성은 REST 유닛의 끼워 넣기 시험이 맡는다.

감사 판정(행 불일치, 요청 주체 누락, 다른 조직 감사에 생긴 행)은 단계마다 모아 두었다가 마지막 API 프로세스를 정상 종료하고 API 로그를 검사한 뒤 한 번에 실패로 보고한다. 401 요약 행과 API의 집계 행은 생기는 시점이 창과 기동·종료에 달려 있어 단계 비교에서 따로 두고 위 4단계에서 판정한다. 단계별 감사 행, 따로 둔 요약 행, 집계 행, 판정은 증거 디렉터리의 `e2e-25-audit.json`에 남고, API 로그는 프로세스마다 `e2e-25-api.log`·`e2e-25-api-killed.log`·`e2e-25-api-restarted.log`에 남는다.

준비 조건은 기다림으로만 맞춘다. 고정 sleep이나 재시도로 실패를 덮지 않는다. TOTP는 서버가 받아들이는 다음 시간 창이 열릴 때까지 기다린다. 실행 시간은 약 140초이고 대부분 TOTP 대기다. 설정 토큰, 비밀번호, TOTP 비밀, 세션, 증명, AI 토큰, 복구 코드는 모든 응답, CLI 출력, API 로그, 감사 행에서 카나리로 검사한다.

`python3 -E -B test/e2e/run.py <증거 디렉터리> e2e-25`처럼 두 번째 인수에 쉼표로 구분한 점검 이름을 주면 그 점검과 정리 점검만 실행한다. k3s 점검을 고르지 않으면 정리 점검은 k3s 네임스페이스를 조회하지 않는다.

## 전체 스택 픽스처

`stack_test.go`의 `startFullStack(t)`는 설치 하나를 출시 바이너리로 띄운다. 런타임 셀을 다루는 시험은 이 픽스처 위에서 제품 REST로 요청한다. 통합 시험 패키지끼리는 서로 가져올 수 없으므로 픽스처와 그것을 쓰는 시험은 이 패키지에 둔다.

- `codename-server`, `codename-agent`, `codename`을 빌드하고, `codename-server`를 signer·worker·gateway·api 네 역할의 컨테이너로 실행한다(권한 없음). signer·worker·gateway는 서로 다른 UID로 돌고 `/etc/codename/<역할>/server.json`을 기본 경로에서 읽는다. API는 시험을 실행한 사용자의 UID로 돌아, 시험이 로컬 운영자처럼 API 전용 디렉터리의 초기화 소켓에 접근한다.
- 설치마다 루프백 주소 하나를 골라 관리 `:8443`, 노드 세션 `:7443`, 등록 `:7444` 리스너를 연다. 등록 주소의 포트가 고정이라 주소로 설치를 구분한다.
- 네 역할은 호스트 네트워크가 아니라 역할 네트워크에 있다(`rolenet_test.go`). 보유 컨테이너 `<접두사>-net`이 랩 네트워크에만 붙고, 역할은 `--network container:<접두사>-net`으로 그 네임스페이스를 함께 쓴다. 위 리스너는 그 네임스페이스 안의 루프백 주소다.
  - 시험 프로세스는 `run/net`의 Unix 소켓 중계로 API와 게이트웨이에 닿고, 역할은 같은 중계로 호스트의 PostgreSQL에 닿는다. 중계는 연결 전에 상태 바이트 하나(대상에 닿았는지)를 보낸다.
  - 중계의 네임스페이스 쪽은 시험 바이너리 자신(`TestStackNetworkPeer`)이다. CI의 `-race` 바이너리가 glibc를 쓰므로 고정 PostgreSQL 이미지에서 돌린다.
- 랩 네트워크(`lab_test.go`)는 공개 대역 192.52.193.0/24의 /29 하나를 쓰는 internal 브리지이고, 게이트웨이를 격리 모드(`com.docker.network.bridge.gateway_mode_ipv4=isolated`)로 둔다. 호스트에서 랩 IP로는 접속되지 않는다. 역할은 `--add-host`로 랩 이름을 받고 `SSL_CERT_FILE`로 랩 CA를 신뢰한다.
  - 스택마다 `checkLabEgress`가 역할 네트워크 안의 probe 컨테이너에서 확인한다: 랩 서비스와 TLS 검증 접속이 되고 랩 이름이 풀린다. 공개 주소, 랩 블록의 다른 /29, 호스트의 IPv4 주소로는 경로가 없고 공개 이름은 풀리지 않는다. 네 역할이 모두 그 네임스페이스에 있다.
- 설치 프로그램 몫은 설치 문서(`deploy/roles/README.md`)의 출시 명령으로 한다. 둘 다 설치 호스트의 root처럼 root 컨테이너에서 돌리고, 입력은 root 소유 파일로 둔다.
  - DB 준비: `codename-server install database`가 기반 역할, 역할별 로그인(`cn_<역할>_…`), River 스키마와 설치별 접근 정책, 이관을 만든다. 이관에는 고정 goose를 쓴다. 시험은 `CN_TEST_GOOSE`가 가리키는 goose(`scripts/ci/install-tool goose`)를 컨테이너의 기본 경로 `/usr/local/libexec/codename/goose`에 root 소유로 복사한다. 이 변수가 없으면 픽스처는 바로 실패한다. CI의 `make test-e2e`는 이 변수를 넘긴다. `run.py`나 `evidence.py`를 직접 돌릴 때는 `CODENAME_TEST_POSTGRES` 등과 함께 직접 넘긴다.
  - 자격 디렉터리: 각 역할은 명령이 만든 `/etc/codename/db/initial/<역할>.dsn`을 읽는다. 스택의 `db/`를 모든 역할 컨테이너의 같은 경로에 읽기 전용으로 붙인다.
  - 설치 행, 작업 서명 신뢰 키, 설정 토큰: `codename-server init --access local`을 실행한다. 복구 DSN은 `db/initial/recovery.dsn`을 쓴다.
  - 그 뒤의 변경은 소유자 세션의 계획·적용 요청(`plan`, `apply`)으로만 한다. `admin` 연결은 관측에만 쓴다.
- 준비는 조건을 기다린다. signer는 두 소켓, worker는 DB 준비가 만든 자기 로그인의 세션, gateway는 두 리스너, API는 초기화 소켓과 관리 리스너다. 리스너는 중계를 거쳐 확인한다. 기다리는 동안 역할 프로세스가 끝나면 그 로그와 함께 바로 실패한다.
- `stopRole`·`restartRole`로 역할을 내렸다 올리고, `logs`로 역할 로그를 읽어 자격 노출을 확인한다. 끝나면 컨테이너와 임시 디렉터리를 지운다.
  - 스택의 컨테이너와 네트워크는 스택 라벨(`codename.example/e2e-stack`)과 러너의 실행 라벨(`codename.example/ir0-gate`, `CODENAME_IR0_GATE_ID`)을 단다. CI의 잔여 검사는 실행 라벨로 찾는다.
  - 제거는 Engine API로 한다. 엔진에 이미 없는 것은 제거된 것으로 보고, 그 밖의 제거 실패는 시험 실패다. 마지막에 `leftovers`가 스택 라벨로 남은 자원을 찾아 실패로 올리고 지운다.
- 노드는 DinD 데몬이다(`daemons`). `node_test.go`의 `enrollNode`는 제품 경로만 쓴다:
  1. 서버를 REST로 등록하고, 1회용 등록 토큰을 소유자 step-up으로 발급한다.
  2. 출시 `codename-agent enroll`이 토큰을 표준 입력으로 받아 등록하고, 지문을 출력한 뒤 기다린다.
  3. 소유자가 그 지문을 API가 보여 주는 지문과 대조한 뒤 승인한다. step-up의 `targetRef`는 등록 ID, `requestDigest`는 `trust.EnrollmentApprovalDigest`다.
  4. 에이전트는 인증서를 받은 뒤 노드의 Docker 엔진에서 게이트웨이와 세션을 맺는다. 픽스처는 첫 진행 체크포인트가 저장될 때까지 기다린다.
- 등록 명령의 형식은 `stackNode.enroll` 한 곳에만 둔다.
- 픽스처가 다룬 자격(설정 토큰, 등록 토큰, step-up 증명)은 `canary`로 모은다. `leakedCanaries`가 역할 로그, 에이전트 출력, 저장 행에서 이 자격을 찾는다. 관리 API의 모든 응답(거부 포함)은 `scanReply`가 본문과 헤더에서 이 자격과 소유자 자격을 찾는다. 자격을 발급하는 응답은 자기가 발급한 자격만 담을 수 있다.
- 밖에서 읽은 출력(응답 본문·경로, 역할 로그, 에이전트·명령 출력, 오류)은 `redact_test.go`의 `redacted`·`showOutput`을 거쳐서만 실패 메시지·로그·증거에 남는다.
  - 실행이 다룬 자격(`runSecrets`)은 `[종류 #번호]`로 바뀐다. 목록에 없는 출시 토큰, PEM 개인 키, age 식별자, DSN 암호는 꼴 이름으로 바뀐다.
  - root 명령의 출력은 크기만 남긴다(`withheld`).
  - 검출은 가리지 않은 원문으로 한다.
- 하위 시험이 픽스처 단계를 쓸 때는 `s.in(t)` 보기를 쓴다. 보기에서 난 실패는 그 하위 시험만 끝내고, 보기가 띄운 것은 그 하위 시험이 끝날 때 지운다. 카나리와 에이전트 실행 기록(`stackRecord`)은 스택과 보기가 함께 쓴다.
- 랩 객체 저장소(`labstorage_test.go`)는 고정 MinIO 이미지를 랩의 `s3` 주소에 TLS로 띄운다. 역할과 설치 호스트 root 명령은 역할 네트워크 네임스페이스에서 `https://s3.lab.example.test`로 닿고 랩 CA로 신뢰한다.
  - 버킷(`rc-bucket`, `rc-checkpoints`)과 사용자 준비, 객체 관측은 저장소 컨테이너 안의 `mc`로 한다.
  - 사용자 비밀 키는 파일에서 표준 입력으로만 넘긴다. 인자, 환경 변수, 엔진의 컨테이너 기록에 남지 않는다.
  - 데이터는 tmpfs에 두어 볼륨을 남기지 않는다.
- 백업 여정(`backupstack_test.go`의 `backupJourney`)은 백업 문서의 순서를 제품 경로로 따른다.
  1. 소유자가 REST로 프로젝트·환경을 만든다. 백업 자격(쓰기용·예비)과 런타임 비밀은 `secret-refs/value/plan`으로 봉인한다.
  2. 소유자가 목적지(접두사 `own`)를 만든다. 계획 적용은 CLI와 같다: 계획에 `ApplyStepUpRequired` 조건이 있으면 `applyChangePlan` step-up을 붙인다. `requestDigest`는 `ApplyDigest(계획 digest)`, `targetRef`는 계획 주체, 범위는 계획 메타데이터의 조직·프로젝트·환경이다.
  3. 설치 호스트 root가 명령 입력을 `/etc/codename/backup`에 둔다(디렉터리 root 0700, 파일 0400, passfile 0600). `codename-server checkpoint destination set`이 체크포인트 자격을 표준 입력으로 받는다. `verify`가 `checkpoint database=N remote=N`(두 값 같음)을 출력해야 한다. 워커가 그사이 체크포인트를 복제하면 2초 간격으로 세 번까지 다시 확인한다.
  4. 소유자가 목적지를 검증하고(`StorageAccess` True, `ReadWriteVerified`) 설치를 대상으로 하는 정책을 만든다.
  5. root가 `codename-server backup run`을 한 번 띄우고(소켓 `executor.create`) 소유자가 백업 계획을 적용한다. 실행기는 종료 0, 백업은 Succeeded여야 한다. 버킷의 객체는 모두 `own/` 아래에 있고 카나리와 평문 덤프 표지(`PGDMP`, `CREATE TABLE`, `CREATE SCHEMA`)가 없어야 한다. 체크포인트 객체는 `codename/<설치>/` 아래에 있어야 한다.
  6. root가 `codename-server backup verify`를 한 번 띄운다. 독립 읽기 자격, 오프라인 복구 식별자, 검증 공개 키, 리허설 DB, 빈 키 복원 디렉터리, 복구 키트를 준다. 소유자가 검증 계획을 적용하면 백업은 Verified이고 리허설 DB에 이 설치가 복원돼 있어야 한다.
  7. AI 토큰(여정 프로젝트 범위)과 인벤토리 PAT를 step-up으로 발급한다.
  - 리허설 DB는 같은 PostgreSQL 서버의 별도 DB(`cn_rehearsal_…`)다. PUBLIC 권한을 거두고 `codename_migrator`에 CREATE를 준다. 세션 로그인은 서버 관리자다. 설치의 `codename_migrator`에는 로그인이 이미 하나 있고, 제품의 사전 점검(`checkDatabaseMemberships`)은 기반 역할마다 로그인 하나만 허용한다. 리허설 전용 로그인을 만들면 그 점검에 걸린다. 시험이 끝나면 DB를 지운다.
  - 실행기는 고정 PostgreSQL 이미지에서 root(기본 권한, `no-new-privileges`)로 돌고, 작업 디렉터리 `/scratch`는 0700 tmpfs다.

`run.py`의 `full-stack` 점검은 두 시험을 실행한다.

- `TestStackServesTheOwner`: 네 역할이 DB 준비가 각자에게 만든 로그인으로 도는지, 소유자가 REST로 프로젝트를 만들 수 있는지, 역할 로그에 소유자 자격이 없는지 확인한다.
- `TestStackEnrollsANode`: 노드 하나가 제품 경로로 등록·승인되는지 확인한다. 인증서와 세션 설정, 에이전트 1·인증서 1인 발급 수, 세션 유지, 자격 비노출을 본다.

CI(`scripts/ci/jobs.json`의 `product-runtime-e2e`)는 이 두 시험과 런타임 셀에 더해 하네스 자체의 단언 두 개를 필수로 돌린다.

- `TestHarnessWithholdsCredentials`: 모조 자격을 심은 자식 시험을 네트워크 없는 별도 컨테이너에서 돌린다.
  - 보고 경로 9개는 실패해야 한다.
  - 자식의 출력과 관측 기록에 심은 값이 원문·hex·base64 어느 꼴로도 남지 않아야 한다.
  - 허용된 발급 응답은 통과해야 한다.
- `TestStackCleanupKeepsToItsRun`: 스택처럼 라벨을 단 컨테이너로 정리를 확인한다.
  - 정리는 자기 스택의 자원만 본다.
  - 실행 라벨이 어긋난 자원은 보고한다.
  - 실패한 제거와 이미 제거된 것을 구분한다.

## RC 권고 바인딩

`TestCriticalAdvisories`(`advisory_*_test.go`)는 RC 보안 원장(`test/security/rc`)이 E2E·CH 시나리오에 건 Critical 권고의 v0.1 CP 셀을 하위 시험 하나씩으로 재현한다. 하위 시험 경로 `TestCriticalAdvisories/<시나리오>/<권고>/v0.1_CP`가 `cases.json`의 `test` 값이다.

- 한 설치에 두 조직을 시드한다. 공격 조직의 관리자 MFA 세션, 프로젝트 범위 AI 토큰, 조회 PAT로 피해 조직의 자원과 범위 밖 자원을 겨냥한다.
- 하위 시험은 같은 요청 형태의 정상 대조를 먼저 통과시킨 뒤, 공격 형태마다 정확한 상태와 문제 코드를 단언한다. 다른 조직의 자원을 가리킨 요청은 없는 자원을 가리킨 쌍 요청과 같은 응답이어야 한다.
- 공격 전후로 다음이 그대로인지 확인한다.
  - 피해 조직의 조직 표 행
  - 공격 조직의 행 수. 거부도 기록되는 감사 행(`audit_events`)과, 거부된 요청까지 세는 AI 요청 계량(`rate_buckets`)은 뺀다
  - 설치 소유자·사용자·멤버십
- 하위 시험들은 AI 토큰 하나를 함께 쓴다. 분 단위 AI 요청 계량이 앞 하위 시험의 요청을 남기지 않도록, 하위 시험마다 정상 대조 전에 공격 조직의 `rate_buckets`를 비운다.
- 심은 비밀과 자격이 응답과 API 로그에 없는지도 확인한다.
- API 역할은 `codename-server`와 같은 진입점으로 시험 프로세스 안에서 돈다. PostgreSQL은 기존 통합 게이트를 쓴다(`CODENAME_TEST_POSTGRES=1`, `TESTCONTAINERS_RYUK_DISABLED=true`).
- API는 GitHub 웹훅 서명을 접수 때 워커의 검증 소켓으로 확인한다. 시험은 같은 시험 바이너리(`TestGitHubVerifyPeer`)를 핀 고정 PostgreSQL 이미지의 컨테이너에서 워커 UID로 띄운다. 피어는 공격 조직 훅의 비밀만 표준 입력으로 받고, 준비 줄을 낸 뒤 입력이 닫히면 검증 건수를 남기고 끝난다. 정상 대조는 그 비밀로 서명하고, 공격자가 고른 키로 서명한 전달은 403 `E-AUTH-002`여야 한다.
- 웹훅 수신기는 API 프로세스마다 한 피어에 16건의 버스트를 준다(R4V-004). E2E-03 사례는 제한기에 닿는 전달 10건을 하나씩 보낸다.
- E2E-25의 GHSA-xmmr-fhf3-cwwj는 열린 라우트 계획(`planRouteSet`)으로 확인한다. 정상 대조는 자기 앱으로 가는 라우트 계획(201)이다. 시드한 웹 서비스에는 라우트가 묶을 HTTP 포트 `http`를 둔다. 공격 형태와 기대 응답은 다음과 같다.
  - 피해 조직의 앱이나 배치 그룹을 가리킨 라우트: 없는 앱·그룹과 같은 404 `E-RES-001`
  - 피해 환경 경로의 라우트: 404 `E-RES-001`
  - 명령을 실은 서비스 이름: 422 `E-REQ-006`
  - 자기 라우트를 피해 조직 라우트의 호스트로 옮기는 계획: 422 `E-ROUTE-002`
  - 없는 세대를 기준으로 한 계획: 409 `E-PLAN-003`
- UI-12의 v0.1 CP 셀(관리 출처, SEC-REQ-012)은 관리 진입점에서 확인한다. 웹 콘솔의 렌더링은 v0.2 웹 셀이다. 모든 응답은 JSON 또는 NDJSON 형식에 `nosniff`, `default-src 'none'; frame-ancestors 'none'`이어야 한다. 관리 출처가 아닌 요청은 다른 사이트·`null`·다른 스킴이나 포트의 `Origin`, 다른 `Host`(DNS 리바인딩 포함)이고, 전달 헤더가 무엇을 주장하든 403 `E-AUTH-002`여야 한다.
  - GHSA-h52r-jxv9-9vhf(쓰기): 프로젝트 이름에 넣은 마크업은 저장 전에 422 `E-REQ-006`으로 거부되고, 관리 출처가 아닌 프로젝트 계획은 거부된다.
  - GHSA-652w-qv22-2r7c(스트림): 정상 대조는 관리 출처에서 연 자기 작업 스트림이다(`until`을 현재로 두어 `end` 기록으로 끝난다). 유효한 자격이 있어도 관리 출처가 아닌 작업 스트림과 로그 따라가기는 거부된다. 자격은 `Authorization` 헤더에서만 받으므로 주소의 `access_token`·`token`·`ticket`이나 쿠키로 보낸 토큰은 401 `E-AUTH-001`이다.
  - GHSA-mw6q-2hmg-mhxv(일회 증명): 정상 대조는 관리 출처에서 step-up 증명으로 발급한 자기 PAT이다. 관리 출처가 아니면 step-up 도전은 발급되지 않고 유효한 증명도 받지 않는다. 증명은 `Codename-Step-Up` 헤더에서만 받으므로 주소나 쿠키에 둔 증명은 필수 헤더가 없는 요청과 같은 400 `E-REQ-001`이다. 터미널 경로로 보낸 WebSocket 전환 요청은 404 `E-RES-001`이고 터미널·exec·attach 작업은 카탈로그에 없다.
  - 주소에 자격을 실은 요청은 주소의 자격 부분을 빼고 기록한다. 시험 로그에 자격을 남기지 않기 위해서다.
- 런타임 셀(워커·게이트웨이·서명기·에이전트 실행)은 이 시험에 바인딩하지 않는다.

`CN_RC_OBSERVATIONS=<파일>`을 주면 하위 시험별 요청·응답 관측을 JSON Lines로 남긴다.

### 런타임 셀

`TestRuntimeAdvisories`(`runtime_advisory_test.go`)는 v0.1 런타임 셀을 전체 스택 픽스처 위에서 재현한다. 하위 시험 경로 `TestRuntimeAdvisories/<시나리오>/<권고>/v0.1_런타임`이 `cases.json`의 `test` 값이다.

- 실행 태그: 런타임 셀은 `cases.json`에 `integration` 태그만으로 등록한다. RC 증거 수집은 (패키지, 태그) 묶음마다 시험 바이너리 하나를 10분 제한으로 돌리므로, 이렇게 하면 런타임 셀이 `TestCriticalAdvisories`(`e2e`, `integration`)와 다른 실행에 들어간다. 그래서 이 패키지의 파일은 `integration` 태그만으로 빌드된다.
- 설치 구성:
  - 자기 조직 노드 하나: 제품 경로로 등록하고 세션을 유지한다.
  - 피해 조직: v0.1에 조직을 만드는 REST가 없어, CP 하네스처럼 조직·서버·대상과 등록 토큰 행을 SQL로 쓴다. 그 노드는 출시 에이전트로 등록해 승인을 기다린다.
  - 공격 노드: 예비 DinD 데몬에서 등록을 시도한다.
- 사례마다 D-066 분류와 근거 한 줄을 로그에 남긴다. 지금 셀은 모두 (나) 공통 경계다.
- 하위 시험의 순서: 정상 대조 → 공격 → 거부 뒤 상태 비교.
  - 정상 대조 뒤와 공격 뒤에 자기 노드 세션이 살아 있어야 한다.
  - 거부 뒤 비교 대상: 세 노드의 엔진 상태, 노드 발급 수(에이전트·인증서·서명 의도·서명 봉투·영수증), 피해 조직 행, 설치 신원, 피해 노드의 등록 상태.
  - 역할 로그, 에이전트 출력, 저장 행에 카나리가 없어야 한다.
- E2E-25가 E2E-02와 같이 거는 권고(v2pj, 3w2c, wg8x)는 E2E-02 사례를 E2E-25 묶음에서 다시 실행한다. CP 하네스가 두 묶음에 같은 공격을 쓰는 것과 같다.
- E2E-13(`backup_runtime_test.go`)은 맨 마지막에 돈다. 묶음을 시작할 때 한 번 피해 조직의 백업 자산을 시드하고 백업 여정을 돌린다(`prepareBackups`). 저장소, 실행기, 리허설 DB는 묶음이 끝날 때 지운다.
  - 피해 조직의 백업 자산: v0.1은 설치 소유 조직만 백업을 설정·실행하므로(`requireBackupOwner`) REST로 만들 수 없다. CP 하네스처럼 SQL로 쓴다. 프로젝트·환경·볼륨 청구, 백업 자격과 봉인 페이로드(카나리), 랩 저장소의 목적지(접두사 `victim`), 정책, 백업을 실행한 계획·작업, Succeeded 백업이다. 공격 대상으로만 쓴다.
  - v0.1에는 자기 볼륨이나 앱이 없다. 그래서 CP 셀이 자기 볼륨·앱을 대상으로 거는 거부를 자기 노드의 서버(w223)와 여정의 환경(vm5p)으로 건다.
  - AI의 작업 스트림 거부는 프로젝트 밖 환경을 만든 작업과 조직 수준의 백업 작업으로 본다.
  - 거부 뒤 비교에 랩 저장소가 더해진다. `rc-bucket`은 객체가 etag까지 그대로이고 새 객체가 없어야 한다. `rc-checkpoints`는 기존 객체의 etag가 그대로여야 한다. 워커가 체크포인트를 더할 수 있으므로 추가는 허용한다.
  - 시간: 여정의 step-up은 9번(비밀 3, 목적지, 정책, 백업, 검증, 토큰 2)이다. TOTP 창은 30초마다 하나씩 열리므로 여정에 몇 분이 든다. 전체 실행은 증거 수집의 10분 제한 안에 들어야 한다.

## 시나리오 원장

`scenarios.py`는 06 §6.1의 E2E-01~29와 §6.3의 CH-01~26을 담는다. 각 항목에는 다음이 있다.

- 첫 RC
- 부분 점검
- 여정 점검
- 미노출 REST 작업 ID
- REST 외 차단 단위
- 남은 단언
- 옵트인

`run.py`는 `internal/cp/rest/exposure.yaml`과 대조해 아직 열리지 않은 작업만 `blocked_by.rest`에 남긴다. 새로 열린 작업은 `exposed_rest`에 기록해 활성화 후보로 표시한다. 상태는 다음과 같다.

| 상태 | 뜻 |
|---|---|
| `passed` | 여정 점검이 통과했고 차단 항목이 없다 |
| `partial` | 여정 점검은 통과했지만 남은 단언이 차단 항목을 기다린다. CH는 부분 시험 근거만 있다 |
| `skipped` | 부분 점검만 있거나 여정 점검에 옵트인이 필요하다 |
| `missing` | CH 주입과 합격 기준을 덮는 시험이 없다 |
| `deferred` | 첫 RC가 현재 범위(`v0.1`) 뒤다 |
| `failed` | 연결된 점검이 실패했다 |

부분 시험의 통과는 여정 통과로 올리지 않는다. 결과는 `e2e-results.json`의 `scenarios`와 `chaos`에 남는다.

E2E-02·03·04·05·06·09·10·11·14·15·23·29는 전체 스택 픽스처를 사용한다. 실행기는 이번에 빌드한 바이너리의 해시를 픽스처에 넘기고, 전제 누락으로 끝난 여정은 `scenario-status.tsv`에도 사유를 기록한다. 최초 RC에서 건너뛴 20개 시나리오와 기존 증거는 [역할 여정 보고서](ROLE-JOURNEYS.md)에 있다.

```sh
evidence=$(mktemp -d)
scripts/dev/preflight-heavy
CODENAME_E2E_K3S_ROUTES=1 CN_TEST_GOOSE="$(scripts/ci/install-tool goose)" \
  scripts/dev/heavy --weight 3 python3 -E -B test/e2e/run.py "$evidence" \
  e2e-02,e2e-03,e2e-04,e2e-05,e2e-06,e2e-09,e2e-10,e2e-11,e2e-14,e2e-15,e2e-23,e2e-29
```

| 실행 입력 | 적용 |
|---|---|
| `CODENAME_E2E_K3S_ROUTES=1` | 별도 k3s의 Ingress·Gateway 및 TLS 런타임 시험과 E2E-11 D/K 혼합 여정 |
| `tools/versions.lock`의 `buildkit`, `docker` 이미지 | 전용 빌더 네임스페이스에 미리 적재하는 E2E-03·06 픽스처 |
| PostgreSQL 18의 `pg_dump`와 `pg_restore` | 격리 PostgreSQL 백업·복원 및 이력 역행 관측 |
| `CODENAME_E2E_VM=1`, `CODENAME_E2E_VM_INSTALL_DRIVER` | 참조 VM 설치 측정 |
| `CODENAME_E2E_CLOUDFLARE=1`, `CODENAME_E2E_TAILSCALE=1`, `CODENAME_E2E_VM=1` | E2E-24의 필수 옵트인. 현재는 공급자 계약과 로컬 Traefik 경계까지 관측 가능 |

VM 설치 드라이버는 격리 인프라 러너 관리자가 제공하는 실행 파일의 절대 경로다. 고정 argv는 `<실행 ID> <standard|evaluation> <prepare|install-and-verify|cleanup>`이다. `prepare`는 실행 ID 전용 새 VM을 준비한 뒤 `{"fresh_vm":true}`를 반환한다. `install-and-verify`는 설치 명령을 실행하고 실제 첫 관리자 세션과 공개 관리 포트를 확인한 뒤 관리 세션과 외부 경로 관측에 필요한 접속 정보를 반환한다. `cleanup`은 부분 준비 실패 뒤에도 그 실행 ID의 리소스를 정리하고 `{"removed":true}`를 반환한다. 준비·정리 시간을 제외하고 프로필별 10건의 nearest-rank p90을 잰다. 시험 실행 ID와 요약 증거만 아카이브한다.

`dist/ci/run.*/`에는 시나리오 상태·커밋·정리 결과, Go 시험 이벤트, 라우트의 세대와 응답 리비전, 20 RPS 원시 요청, 장애 주입과 연속 20개 정상 응답, 설치 사전 검사와 선택 VM 설치 측정치를 남긴다. 로컬 Traefik 측정은 외부 HTTPS 출시 SLO의 일부인 라우트 적용과 관측을 다룬다. CP 작업과 Docker 배치의 준비·드레인은 기존 DinD 롤아웃 시험으로 실행한다. RC 권고 원장의 상태는 권고별 필수 지원 셀의 후보 증거가 있어야 합격으로 판정할 수 있다.

### 성능 타깃

| 타깃 | 관측 및 합격선 |
|---|---|
| `make test-perf-edge` | Traefik HTTPS에서 20 RPS·전환 10회·오류 0. 라우트 게시부터 이전 응답이 끝날 때까지와 드레인 종료 시각을 기록한다. 명시적 라우트 복귀 10회 p95 ≤ 60초, 실제 Traefik 백엔드 제외 ≤ 15초, 정상 응답 ≤ 30초 |
| `make test-perf-dind` | 독립 DinD 두 노드에서 배치·전환·드레인 10회, 20 RPS 오류 0, 이전 정상 digest 복귀 ≤ 60초 |
| `make test-perf-cp` | A는 역할 준비 후 2초, B·C는 사용 묶음의 마지막 응답 후 10초·200초에 시작한다. 각 구간에서 같은 300ms 칸의 역할별 프로세스 VmRSS를 합한 표본 5개 중 최고를 판정한다. PostgreSQL의 모든 postgres PID도 같은 칸에서 별도 합산한다. CP ≤ 200 MiB, PostgreSQL ≤ 256 MiB, B−A API 증가 ≤ 16 MiB를 검사한다. 부분 합 한도 초과도 실패다. |
| `make test-perf-queue` | 디스패처 구성요소 적합성. QR-02의 접수 ID·실제 리소스 대조는 별도로 수행한다 |
| `make test-perf-revocation` | 작업·스트림 폐기 회귀 및 열린 스트림 60초 이내 차단 (QR-14 일부) |
| `make test-perf-k3s-gateway` / `make test-perf-k3s-ingress` | 기존 일회용 클러스터에 핀 이미지 적재. HTTPS 응답의 인스턴스를 Service 소유 EndpointSlice와 Deployment가 소유한 준비 Pod의 실제 digest로 검증 |
| `make test-perf-mixed` | DinD+k3s 및 인메모리 상태 전이 진단. QR-12의 참조 VM·합성 제어면 스트레스는 미측정 |
| `make nightly-perf-onboarding` | 새 참조 VM에서 프로필별 10회, 설치 p90 ≤ 300초, 첫 외부 HTTPS 배포 p90 ≤ 900초 |
| `make nightly-perf-outage` | CP 업무·관리 중단 상태에서 외부 HTTPS 30분, 기존 앱 가용성 ≥ 99.9% |

빌드 ID별 OCI manifest digest는 `tools/versions.lock`의 `fixture-image`에 고정한다.
`python3 -B test/e2e/revision_image.py <기존 출력 디렉터리>`로 빌드하면 고정 도구 체인과 정규 OCI 아카이브를 사용하고 digest 불일치 시 중단한다.
앱은 빌드 ID, `FIXTURE_MARKER`, 호스트 이름을 응답 헤더로 돌려준다. 배포 기록의 리비전 ID와 이미지는 하네스가 비교한다.
QR-07 에지 장애 주입은 현재 실행당 1회다. 연속 정상 응답 조건은 50ms 간격의 정상 HTTPS 응답 20개다. 시간을 처음 정상 응답과 확정 시점으로 나누어 남긴다.

야간 VM 드라이버의 `prepare`에는 `os_image_digest`, `vcpus`, `memory_mib`, `network`, `image_cache`, `dns_preparation` 필드가 필요하다. 표준 및 평가 프로필을 각각 준비한다.
`guide-and-deploy`는 가이드 준비부터 레지스트리·DNS·GitHub App 연결 및 배포까지 실행한다. `prepare-outage`는 기존 공개 앱을 준비한다.
두 명령은 독립 관측용 `url`, 선택 `ca_file`, `revision_id`, `fixture`를 반환한다.
참조 앱은 `build`, `marker`, `digest`, `runtime`과 함께 Docker의 실행 라벨 `run_id` 및 `container_ids`, 또는 Kubernetes의 `kubeconfig`, `namespace`, `service`, `deployment`, `deployment_uid`를 반환한다.
표지가 없는 평가자 앱은 `fixture: false`와 `active_revision`을 반환한다. `active_revision`은 제품에서 확인한 뒤 기록한다.
게이트 JSON과 원시 이벤트는 `CI_EVIDENCE_ROOT`의 실행별 디렉터리에 보존한다.

에지 성능 프로필은 새 Docker 컨테이너의 readiness, Traefik 전환, 이전 컨테이너의 정상 종료를 차례로 관측한다. 제품 REST 작업 접수 및 디스패치가 필요한 출시 QR-04·05는 별도로 판정한다. `route_restore_p95_s`는 Traefik 구성요소 복귀 시간이다. k3s 성능 프로필은 일회용 클러스터 준비 시간과 Service 선택자 변경부터 연속 정상 응답 및 이전 Pod 삭제까지를 따로 기록한다.

VM 관리 상태 관측에는 신뢰 가능한 `url`, 선택적 `ca_file`, 실험용 `token`을 받는다. 설치 드라이버는 `session_probe`와 외부 관측기의 `public_management_probes`를 반환한다. 장애 준비에는 `management_probe`와 시험 전용 쓰기 요청의 `write_probe`가 필요하며, 후자는 `body`를 추가로 제공한다. `restore-cp` 이후 관리 세션과 앱 HTTPS를 다시 검사한다. 고정 OS와 일회용 인스턴스의 시초 상태는 실험 제공자의 별도 증거가 필요하다.

성능 게이트는 실행 시작과 종료의 후보 SHA와 작업 트리를 대조하며 샘플링 중 1분 부하가 48을 넘은 결과를 거부한다. 공유 Docker 데몬에는 잠금 파일과 일치하는 픽스처 이미지를 캐시한다.

성능 결과는 `component`(랩 구성요소 통과), `lab`(진단 기준 충족), `vm-candidate`(후보 VM 관측), `failed`(적격 실행에서 단언 실패), `unmeasured`(미측정)를 구분한다. 준비 실패는 실행 상태와 원인에 별도로 기록한다. 출시 판정은 동일 SHA 서명 아티팩트 digest와 VM 증거를 대조하는 RC 단계에서 수행한다. QR-04의 k3s 전환 1회는 달성 19.8 RPS를 검사하고 전환 지표를 남긴다. QR-04 판정은 미측정이다. 이전 후보의 QR-08 결과는 가짜 설치 호스트 구성요소 시험이었다. E2E-18은 업그레이드 조립과 참조 VM이 제공될 때까지 `skipped`다.

`make ci-performance PERF_PROFILE=<profile>`은 Runquill에서 성능 프로필 한 건을 실행한다. `make ci-performance-nightly`는 DinD 전용이며 격리 기간에도 실행한다. 두 대상은 Python 종료 코드 0을 통과로, 1을 실패·무효·격리·건너뜀으로 전달한다. Make는 실패를 2로 반환한다. `test-perf-*`와 `nightly-perf-*`의 직접 실행은 로컬 진단이다.

Runquill은 후보 SHA와 프로필을 키로 실행을 직렬화하고 이전 증거를 보존한다. 최초 실행만 `CN_PERF_ATTEMPT=1`과 `CN_PERF_PREVIOUS_SHA256=first`로 시작한다. 이후에는 키별 연속 실행 번호 `CN_PERF_ATTEMPT`, 이전 `performance-receipt.json`의 경로 `CN_PERF_PREVIOUS_RECEIPT`, 같은 파일의 SHA-256 `CN_PERF_PREVIOUS_SHA256`을 전달한다. digest와 실행 번호는 CI가 보존한 메타데이터에서 가져온다. 원장이 없거나 바뀌면 측정을 시작하지 않고 실패한다. 성공·실패와 관계없이 `CI_EVIDENCE_ROOT/perf-*/`를 산출물로 올리고, 승인된 원장 digest와 함께 보존한다. 원장은 후보 SHA·프로필·실행 번호·`performance.json`의 digest·최초 단언 실패를 담는다.

DinD 과거 최초 실패와 7일 격리의 소유자·만료일·대체 관측은 `dind-quarantine.json`에 기록한다. 최초 실패와 같은 SHA의 판정은 격리 종료 뒤에도 유지된다. 야간 예약이 누락되면 미실행으로 기록한다. `CODENAME_DIND_COMPARE_EXEC=1`은 기존 요청별 Docker exec 경로를 조사할 때만 사용한다.

QR-11의 냉기동 창은 역할 준비부터 A 종료까지이고, 사용 뒤 창은 마지막 응답부터 C 종료까지다. 관리자 PostgreSQL 연결은 첫 창 전에 닫고, RSS·Pss는 두 창에서 호스트 procfs로 읽는다. 하네스의 HTTP·DB 요청과 접속, 프로파일 요청, 하네스의 런타임 추적에 나타난 강제 GC·OS 메모리 반환, 기록 경계를 통과하는 시험 훅, 표본 일정과 역할 GC 환경의 위반은 무효로 판정한다. 역할은 운영 Go 런타임 기본값으로 기동한다. 제품 기본 주기 작업과 gctrace는 계속 두며, 제품 로그에 나타난 주기 작업 횟수만 센다. 노드 세션·Git 폴링·레지스트리 GC·백업·알림·업그레이드 일정은 측정을 위해 활성화하지 않는다. 운영 빌드의 최종 판정은 IR-2 D가 맡는다.
