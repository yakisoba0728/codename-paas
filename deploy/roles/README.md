# 컨트롤 플레인 역할 권한

`codename.conf`는 systemd-sysusers 입력이며 `codename-tmpfiles.conf`는 systemd-tmpfiles 입력이다.
역할별 계정은 독립 UID와 기본 그룹을 사용한다. 계정 생성 후 시스템에서 조회한 UID를 IPC 상대 UID로 설정한다.
공통 서비스 템플릿과 인스턴스별 drop-in은 함께 배치한다.

| 역할 | 자격 파일 경로 | Unix 소켓 |
| --- | --- | --- |
| api | `/etc/codename/api/`의 전용 DB 자격, 관리 TLS 키 | `/run/codename/bootstrap/` 및 `/run/codename/provider-material/accept.sock` 소유, 레지스트리 검증 소켓 연결 |
| gateway | `/etc/codename/gateway/`의 전용 DB 자격, 서버 TLS 키, 노드 CA 공개 인증서 | signer의 등록·세션 권위 소켓 연결 |
| worker | `/etc/codename/worker/`의 전용 DB 자격 | 서명·공급자 암호문 접수 소켓 연결, `/run/codename/registry-inspection/` 소켓 소유 |
| signer | `/etc/codename/signer/`의 전용 DB 자격, 작업 서명 seed, 노드 CA 개인키 | `/run/codename/sign/work.sock` 및 `/run/codename/session/agent.sock` 소유. 환경 변수로 구성하면 `/run/codename/gateway-session/` 소켓 소유 |

개인키는 해당 역할 소유의 `0400` 파일, DB 자격은 해당 역할 소유의 `0600` 파일로 배치한다. 작업 서명 seed는 raw Ed25519 32바이트 형식이다.
소켓은 `0660`이고 상위 setgid 디렉터리가 전용 그룹을 상속시킨다.
등록 접수와 세션 권위는 signer가 제공하며 gateway UID, 작업 서명과 공급자 암호문 접수는 worker UID만 받아들인다. 클라이언트도 서버 UID를 확인한다.
관리자 초기화 소켓은 API 전용 디렉터리에 별도로 둔다.

`db/roles.sql`의 NOLOGIN 역할을 사용한다. 각 프로세스에는 별도의 NOINHERIT 로그인과 고유 자격을 발급한다.
DB를 준비할 때는 `db/roles.sql`, `db/database-access.sql` 순서로 실행한다.
새 설치에서는 `db/new-install-schemas.sql`을 이어서 실행한다. 복원에서는 아카이브가 스키마를 생성한다.
DB 소유자 또는 superuser가 접속해서 `db/database-access.sql`을 적용한다. 이 스크립트는 PUBLIC의
CONNECT와 TEMP를 회수한다. 설치 관리자는 각 전용 로그인과 이관 로그인에 대상 DB의 CONNECT를
명시적으로 부여한다. 기반 역할을 준비했다면 설치 점검의 `--db-logins-file`에 아래 형식으로
기대한 로그인 이름을 전달한다. 설치 점검은 이 목록을 카탈로그와 대조한다. 각 로그인에는 대응 `codename_<role>` 멤버십만
`WITH INHERIT FALSE, SET TRUE, ADMIN FALSE`로 부여한다.
마이그레이션과 초기 시드 자격은 런타임에 배치하지 않는다.
새 설치는 `db/database-access.sql`과 `db/new-install-schemas.sql`을 순서대로 적용한다.
복원 대상은 `db/database-access.sql`까지만 실행한다. 아카이브가 스키마를 만들며,
복원 로그인에는 `codename_migrator`의 `SET` 멤버십이 필요하다. DBA가 권한을 미리 준비했다면
`--dba-prepared`를 지정한다. 복원 연결에서 SET ROLE, migrator의 CREATE, PUBLIC의 CONNECT·TEMP,
`public` 스키마의 CREATE 및 기반 역할 멤버십을 점검한 뒤 `pg_restore --role=codename_migrator`를 실행한다.

worker, gateway, signer 서비스는 `/etc/codename/<role>/server.json`을 읽는다. 별도 파일을 쓸 때는 `CODENAME_ROLE_CONFIG`로 절대 경로를 지정한다.
각 JSON에는 `Installation`과 `DatabaseDSNFile`이 필요하다. 역할 설정과 DB 자격 파일은 해당 역할 또는 root 소유의 `0400` 또는 `0600` 파일로 둔다.
Unix 소켓 설정에는 절대 `Path`와 상대 프로세스의 `PeerUID`를 지정한다.

| 역할 | 추가 설정 |
| --- | --- |
| worker | `WorkerPrincipal`, `WorkerSocket`. 체크포인트 복제는 기본으로 함께 실행한다. 명시적으로 끄려면 `CheckpointReplication: false`를 지정한다. |
| gateway | `Listen`은 7443 운영 리스너, `EnrollmentListen`은 7444 등록과 복귀 리스너의 주소다. `TLSCertificate`, `TLSKey`, `NodeCA`, `GatewaySocket`을 지정한다. `TLSKey`는 gateway 또는 root 소유이며 허용 권한은 최대 `0640`이다. |
| signer | `SigningSeed`, `SigningKeyID`, `NodeCA`, `WorkerSocket`, `GatewaySocket`. 인증서 발급과 갱신용 `NodeCAKey`는 signer 소유 32바이트 Ed25519 seed 파일이다. 초기 등록 토큰을 검증하려면 발급자가 쓰는 용도별 MAC 키를 signer 읽기 전용 `EnrollmentTokenKey`에 두고, `EnrollmentLookupSocket`에 API 소켓 경로와 UID를 둔다. 인증서와 작업 서명 seed는 분리한다. |

worker는 설치 ID, DB 자격 파일, 실행 주체를 역할 JSON에서 읽는다. worker 환경에서 `CODENAME_INSTALLATION_ID`, `CODENAME_DATABASE_DSN_FILE`, `CODENAME_WORKER_PRINCIPAL_ID`, `CODENAME_CHECKPOINT_WORKER_ONLY`를 제거한다. 백업 기능을 사용하려면 `CODENAME_BACKUP_PROBE_SOCKET`과 `CODENAME_BACKUP_API_UID`를 지정한다. `CODENAME_BACKUP_EXECUTOR_SOCKET`도 지정하면 같은 worker가 백업 River 큐를 처리한다.

API 서비스는 `/etc/codename/api/environment`에 `CODENAME_INSTALLATION_ID`, `CODENAME_DATABASE_DSN_FILE`,
`CODENAME_IDENTITY_KEY_FILE`, `CODENAME_MANAGEMENT_ADDRESS`, `CODENAME_BOOTSTRAP_SOCKET`을 설정한다.
초기 등록을 사용할 때 API는 `CODENAME_ENROLLMENT_LOOKUP_SOCKET=/run/codename/enrollment-lookup/lookup.sock`과 `CODENAME_ENROLLMENT_LOOKUP_SIGNER_UID`를 설정한다. signer는 토큰 MAC으로 API에서 조직 ID와 등록 ID를 받고, 두 값이 일치하는 DB 색인 행만 읽는다. API와 signer의 조회 소켓은 같은 버전으로 배치한다.
관리 출처와 접근 프로필은 설치 행에서 읽는다. 로컬 TLS를 쓰면 `CODENAME_MANAGEMENT_CERT_FILE`과
`CODENAME_MANAGEMENT_KEY_FILE`을 지정한다.

등록된 Docker 에이전트에는 기존 `CODENAME_AGENT_RUNTIME_CONFIG_JSON`과 함께 `CODENAME_AGENT_SESSION_CONFIG`로
세션 설정 파일의 절대 경로를 지정한다. 세션 JSON에는 `Identity`, `Certificate`, `CA`, `CAFingerprint`, `Journal`,
`InstallationID`, `OrganizationID`, `AgentID`, `TargetID`, `EnrollmentGeneration`, `TrustGeneration`,
`SigningKeyID`, `SigningPublicKey`가 들어간다. 지문과 공개 키는 소문자 16진수 형식이다.

승인된 OCI 리비전과 단일 Docker 배치의 `EnsureRevision`은 River에서 worker로 들어온다.
`bootstrap.DeploymentIssuer.IssueDeploymentStep`은 R4에서 승인하고 임대한 `ApprovedDeploymentStep`을 받아 PostgreSQL에 의도를 기록하고 `cpipc.StepSigner.SignApprovedStep`을 호출한다. 이 IPC 메서드는 signer의 `ports.WorkSigner.SignApprovedStep`에 연결된다. signer는 독립 근거를 다시 계산한 후 봉투를 기록한다. gateway 전달과 worker 영수증 검증은 그 봉투와 수신함을 사용한다.

만료 복귀를 켜려면 에이전트 세션에 `EnrollmentAddress`와 소유자 전용 `ReturnDirectory`를 설정한다. 에이전트는 복귀 키와 CSR을 먼저 보존하며 `return-request.json`에 운영자 확인용 지문을 기록한다. 승인이 소비되면 새 등록 세대 인증서로 연결을 다시 맺는다. 승인 거래를 호출하는 관리 경로는 해당 역할의 승인 인터페이스에서 구성한다.
역할 설정 파일 없이 환경 변수로 구성하는 독립 운영 리스너에는 gateway의 `CODENAME_INSTALLATION_ID`, `CODENAME_DATABASE_DSN_FILE`,
`CODENAME_GATEWAY_CERT_FILE`, `CODENAME_GATEWAY_KEY_FILE`, `CODENAME_GATEWAY_NODE_CA_FILE`을 설정한다.
`CODENAME_GATEWAY_LISTEN_ADDRESS`를 생략하면 7443에서 수신한다. gateway와 signer에는 같은
`CODENAME_GATEWAY_SIGNER_SOCKET` 경로(기본 배치 디렉터리 `/run/codename/gateway-session/`)와
호환 버전 `CODENAME_GATEWAY_AGENT_VERSION`을 설정한다. gateway에는 `CODENAME_GATEWAY_SIGNER_UID`,
signer에는 `CODENAME_GATEWAY_SIGNER_GATEWAY_UID`를 설정한다. signer는
`CODENAME_WORK_SIGNING_SEED_FILE`과 signer DB 역할로 노드 신원, 저널, 임대와 영수증 ACK를 확인한다.
gateway의 PostgreSQL 역할은 영수증 수신함에 INSERT만 한다.

API의 공급자 접수 소켓을 켜려면 `CODENAME_PROVIDER_MATERIAL_SOCKET`에 소켓 경로,
`CODENAME_PROVIDER_MATERIAL_WORKER_UID`에 worker UID를 설정한다. 공급자 접수는 공통 수신 키 파일의
`connector`·`tailnet-join` 키를 사용한다.

용도별 비밀 키 대조와 비공개 OCI 아티팩트 검증은 공통 역할 IPC 소켓을 사용한다.
기본 경로는 `/run/codename/registry-inspection/worker.sock`이다. API에는
`CODENAME_REGISTRY_INSPECTION_WORKER_UID`, worker에는 `CODENAME_REGISTRY_INSPECTION_API_UID`로
상대 역할의 UID를 설정한다. 설치 프로그램이 제공하는 `CODENAME_WORKER_UID`와 `CODENAME_API_UID`도 사용할 수 있다.

| 환경 변수 | 경로 | 소유 역할 |
| --- | --- | --- |
| `CODENAME_SECRET_MASTER_KEY_FILE` | `/etc/codename/secret-master.age` | worker |
| `CODENAME_SECRET_KEYS_FILE` | `/etc/codename/secret-keys.json` | worker |
| `CODENAME_SECRET_RECIPIENTS_FILE` | `/etc/codename/secret-recipients.json` | API |

세 파일의 모드는 `0400`이다. 설치 마스터 키와 용도별 키는 age 하이브리드 형식이다.
소유 UID나 모드가 다르거나 일반 파일이 아니면(링크 포함) 역할이 시작하지 않는다. 파일이 없거나 형식이
틀리면 역할은 시작하고 해당 용도의 시크릿 쓰기와 단계만 거부한다.
worker는 감싼 키 목록을 용도별로 연다. 한 용도의 목록이 열리지 않으면 그 용도만 거부하고 다른 용도는 계속 쓴다.
worker는 시작할 때와 root 회전이 요청할 때만 목록을 다시 읽는다. 다시 읽을 때 파일 전체를 읽지 못하거나
키 ID 이력을 DB에 기록하지 못하면 쓰던 키를 그대로 둔다.
감싼 키 목록은 용도를 키로 하는 JSON 객체다. 각 값은 용도별 `key_id`, `wrapped`(`KeyID`는 마스터 키 ID,
`Data`는 base64 암호문), `state`(`active`·`retired`·`compromised`)를 담은 배열이다.
용도마다 활성 키 하나와 모든 은퇴 키를 보관한다.
API는 공개 수신 키를 시작 시 읽고, 60초마다 파일을 다시 읽어 worker의 활성·은퇴 키 ID와 대조한다.
worker는 이 조회에 적재한 키 ID만 답하고 파일을 다시 읽지 않는다. 대조 상태가 바뀌면 용도마다 설치 감사에
한 행을 남긴다. 처음부터 쓸 수 없는 상태와 정상 복구도 기록한다.
은퇴 키와 일치하는 쓰기는 설치 감사에 경고를 남긴다. `compromised` 키와 일치하거나, 불일치나 worker
미도달이면 해당 용도의 쓰기를 `E-PLATFORM-002`로 거부한다. API 역할 UID와 소켓 설정으로
`codename-server status --secret-keys`를 실행하면 용도별 대조 결과를 확인할 수 있다.

로컬 root는 `codename-server install rotate-secret-key --purpose NAME --api-uid UID --worker-uid UID`로
용도 하나를 회전한다. 명령은 두 역할의 키 파일을 직접 대조하고 감싼 키 목록을 원자적으로 교체한다.
API UID를 사용한 역할 IPC로 worker가 목록을 다시 읽게 하고, 새 활성 키와 이전 은퇴 키를 확인한 뒤
공개 수신 키 파일을 교체한다.
확인을 받지 못하면 같은 명령을 다시 실행해 보류된 회전을 완료할 수 있다.
별도 확인 명령 `codename-server install confirm-secret-key --purpose NAME --active-key-id SHA256
--retired-key-id SHA256`은 API UID로 실행한다. root로 실행할 때는 `--api-uid`와 `--worker-uid`도 지정한다.
키 침해가 의심되면 회전 명령에 `--compromised`를 더한다. 이전 키는 `compromised`로 남아 새 쓰기에 쓰이지 않고,
worker는 그 키로 기존 값을 계속 연다. 회전 명령이 출력한 `confirm-secret-key --compromised` 명령을
성공할 때까지 다시 실행한다. API가 새 키로 전환한 뒤 다음 대조에서 그 키를 worker에 알려야 성공한다.
수신 키 파일을 바꾼 뒤 대조 두 주기(약 2분)까지 걸린다.
그 뒤 해당 용도의 시크릿 값을 새 버전으로 회전한다.
worker는 확인에 응답하기 전에 공개 키 ID 이력을 DB에 기록한다. 마스터 키와 감싼 키 목록은 역할 파일에 보존한다.

Basic 자격은 `사용자명:비밀번호` 형식의 쓰기 전용 비밀 값으로 등록한다.
등록한 레지스트리의 HTTPS 출처와 저장소 안에서만 자격을 사용한다.

### 레지스트리 수집

worker의 `RegistryGC`에는 `Organization`, `Registry`, `Origin`, `Repository`, `CredentialFile`을 설정한다.
수집 대상 저장소는 `Organization`에 지정한 조직 전용이어야 한다.
예약과 보호 참조 검사는 해당 조직의 레지스트리 계정 범위에서만 이루어진다.
레지스트리가 삭제를 404 이외의 4xx로 거부하면 worker 경고에 예약된 digest와 HTTP 응답 상태가 기록된다.

### 설치 비밀 키

첫 관리자 설정 전에 로컬 root에서 `codename-server init --api-uid <uid> --worker-uid <uid>
--recovery-kit-file <절대경로>`를 실행한다. 기본 키 디렉터리는 `/etc/codename`이며
`--keys-dir`로 기존 root 소유 디렉터리를 지정할 수 있다. 명령은 위 표의 세 파일을 만들고 모든 용도에
활성 키를 하나씩 둔다. 마스터 키 사본은 복구 키트 파일(root 소유 `0400`)에 쓴다. 복구 키트 파일의 상위
디렉터리도 root 소유여야 한다. 세 파일이 이미 맞으면 새로 생긴 용도의 키만 더하고, 일부만 있으면 거부한다.
`keys check`는 같은 UID와 디렉터리 옵션으로 두 역할의 파일을 대조한다. 용도 회전은 위의
`install rotate-secret-key`를 사용한다.

### 설치 DB 초기화와 설정 토큰

새 전용 PostgreSQL 18 DB에는 설치 호스트의 root에서 먼저 다음 명령을 실행한다.
설치 UUID는 이어서 실행할 `init`과 같은 값을 사용한다.

```sh
codename-server install database --installation "$installation_id" \
  --db-logins-file /etc/codename/install-database.json
```

`install-database.json`은 root 소유 `0400` 파일이다. 다음 예의 UID를 실제 서비스 계정에 맞춘다.
`dsn_file`은 DB 소유자 또는 DBA의 연결 정보를 담은 root 소유 `0400` 파일이다.
`directory`는 root 소유 디렉터리로 만들고 각 서비스 UID가 상위 경로를 통과할 수 있게 한다.

```json
{
  "dsn_file": "/etc/codename/database-admin.dsn",
  "directory": "/etc/codename/db",
  "roles": {
    "api": {"uid": 21003},
    "worker": {"uid": 21001},
    "gateway": {"uid": 21002},
    "signer": {"uid": 21004},
    "recovery": {"uid": 0},
    "backup": {"uid": 0},
    "migrator": {"uid": 0}
  }
}
```

명령은 기반 역할, 역할별 로그인, River 스키마와 접근 정책, 내장 이관을 준비한다.
성공하면 root 소유 `0755` 자격 디렉터리(`/etc/codename/db/initial`)의 경로만 표준 출력에 쓴다.
각 DSN은 해당 UID 소유 `0600` 파일이다.
각 서비스의 `DatabaseDSNFile` 또는 `CODENAME_DATABASE_DSN_FILE`을 해당 역할의 `<role>.dsn`에 연결한다.
`backup.passfile`은 백업 도구에서 사용한다. 기본 goose 위치는 `/usr/local/libexec/codename/goose`이며
고정 도구를 다른 경로에 설치했다면 `--goose`에 절대 경로를 넘긴다.
중단되면 같은 설정과 UUID로 다시 실행한다. 기존 자격과 적용된 이관을 보존하며 이전 `0711` 자격 디렉터리는 `0755`로 갱신한다.

DB 준비가 끝나면 설치 호스트의 root에서 다음 명령을 실행한다. DSN 파일은
`codename_recovery` 역할 전용 로그인 자격을 담고, 신원 키 파일은 API와 동일한 32바이트 키를
담는다. 입력 파일은 root 소유 `0600`으로 둔다. 작업 서명 공개키는 raw Ed25519 32바이트
형식이며 키 ID는 signer 역할 구성과 같아야 한다.

```sh
codename-server init --access local --installation "$installation_id" \
  --management-origin http://127.0.0.1:8080 \
  --recovery-dsn-file /etc/codename/db/initial/recovery.dsn \
  --identity-key-file /etc/codename/install-identity.key \
  --work-key-id "$work_key_id" --work-public-key-file /etc/codename/work-signing.pub \
  --work-key-expires-at "$work_key_expiry"
```

`work_key_expiry`는 RFC3339 시각이다. 초기 설정 토큰은 기본으로
`/etc/codename/setup-token`에 root 소유 `0600`으로 저장하고 명령은 경로만 출력한다.
첫 관리자 등록 전에 토큰이 만료되거나 토큰 파일 저장이 실패하면 `init --resume`에 같은
`--installation`, `--recovery-dsn-file`, `--identity-key-file`만 넘긴다. 새 토큰을
발급하면 이전 토큰을 폐기한다.

### 설치 백업 생성과 검증

설치 UUID를 사용해 기존 River 스키마와 `db/river-access.sql`을 적용합니다. worker의
`CODENAME_BACKUP_EXECUTOR_SOCKET`에는 로컬 실행기 소켓의 기본 경로를 지정합니다. worker는 감싼 키 목록의
`backup` 키로 자격 증명을 엽니다. 기존 자격을 열려면 그 자격을 봉인한 키도 감싼 목록에 포함합니다.
`CODENAME_BACKUP_PROBE_SOCKET`을
함께 사용하면 대상 연결 검증과 체크포인트 복제도 같은 worker에서 실행됩니다. 대상 검증을
사용하는 API와 worker에 같은 소켓 경로를 넣고, API의 `CODENAME_BACKUP_WORKER_UID`와
worker의 `CODENAME_BACKUP_API_UID`에 각각 상대 UID를 지정합니다.

관리 API에서 계획을 만들고 MFA로 승인한 뒤 적용합니다. 작업은 로컬 실행기가 준비될 때까지
River의 `backup` 큐에서 대기합니다. 로컬 root는 다음 명령을 한 번 실행해 해당 유형의 작업
하나를 처리합니다. 소켓의 상위 디렉터리는 root 소유여야 하며 worker 그룹이 소켓에 접근할
수 있도록 설정합니다.

- 생성은 `codename-server backup run`을 사용합니다. `--postgres-tool`은 `pg_dump`,
  `--dsn-file`은 전용 NOINHERIT 덤프 로그인의 비밀번호 없는 DSN 파일을 받습니다.
  `--recipient`에는 오프라인 복구 키의 공개 age recipient를, `--signing-key-file`에는
  전용 Ed25519 서명 키를 16진수로 넣은 파일을 지정합니다.
- 검증은 `codename-server backup verify`를 사용합니다. `--postgres-tool`은 `pg_restore`,
  `--dsn-file`은 기반 역할만 준비한 비어 있는 격리 DB를 받습니다. `--recovery-key-file`,
  `--verification-key-file`, `--read-credential-file`로 각각 오프라인 age 복구 키,
  16진수 백업 공개 검증 키, 독립적인 S3 읽기 자격을 제공합니다. 위임된 체크포인트 키가
  있는 백업에는 `--checkpoint-verification-key-file`로 복구 키트의 `checkpoint_verify_key`를
  16진수로 기록한 별도 파일을 지정합니다. 복원 로그인으로 체크포인트를 읽을 수 없는 경우
  `--checkpoint-dsn-file`에 같은 격리 DB의 전용 NOINHERIT 백업 읽기 로그인 DSN을 지정합니다.
  검증은 읽기 전용 거래에서 복원과 같은 카탈로그·ACL·RLS·행 수 증적과 체크포인트를 확인합니다.
  DB 증적을 포함하지 않은 아카이브는 거부합니다. 검증이 끝난 리허설 DB는
  로컬 운영자가 정리합니다.
- 설치 키 목록을 포함할 때에는 `backup run`에 `--key-api-uid`를 지정합니다. 덤프가 끝난 뒤
  감싼 키 목록과 공개 수신 키 파일을 같은 암호화 백업에 추가합니다. 이 백업을 검증할 때에는
  `--key-api-uid`, `--key-restore-dir`, 별도 복구 키트의 `--master-key-file`을 지정합니다.
- 두 명령은 같은 `--socket` 기본 경로, `--worker-uid`, root만 읽는
  `--backup-credential-file`, 전용 `--scratch` 디렉터리를 받습니다. 필요한 경우
  `--passfile`로 모드 `0600`인 libpq 파일을 지정합니다. 덤프는 `codename_backup` 역할을
  사용하며, 상시 API나 worker에는 덤프 로그인 자격과 복구 키를 설정하지 않습니다.

`checkpoint destination set` 및 `verify`와 한 번 실행하는 백업 명령에 같은
`--backup-credential-file`을 제공합니다. 이 JSON은 기존 `endpoint`, `bucket`, `region`,
`account`, `access_key_id`, `secret_key`, `session_token`에 더해 `installation`,
`organization`, `destination`, `credential_version`, `prefix`를 담습니다. UUID와
자격 정보는 승인된 대상과 봉인된 자격 버전에 일치해야 합니다. 백업 worker는 실행 전에
현재 체크포인트 자격과 승인된 백업 자격의 분리도 확인합니다.

worker는 체크포인트 위치 행의 세대에 해당하는 `/etc/codename/checkpoint-credential.d/<세대>`를
주기마다 읽습니다. `checkpoint destination verify`로 끝 순번과 머리 digest를 확인하면 이전 세대
파일을 지웁니다. 이전 저장소 자격의 폐기는 저장소 운영자가 처리합니다.

운전 중 목적지를 옮길 때 `checkpoint destination set`에 `--recovery-key <Ed25519 seed 파일>`을
지정합니다. 같은 위치에서 자격만 바꿀 때는 필요 없습니다. 이전 위치와 새 위치의 S3 자격은
체크포인트 접두사 아래 `checkpoints/`와 `handover/`의 읽기·목록·조건부 쓰기를 허용해야 합니다.
이전 위치에 닿지 않으면 `--force-unreachable-source --confirm "MOVE WITHOUT SOURCE"`와
`--backup-run-options-file <root 소유 0400 JSON argv 파일>`이 필요합니다. argv에는 `backup run`의
설정 인자들을 넣습니다. 새 위치를 커밋한 뒤 즉시 독립 암호화 백업을 만들고 아티팩트 digest를
설치 감사에 기록합니다. 백업이 완료되기 전에 CP 호스트를 잃으면 이전 백업으로 새 위치를 찾지
못할 수 있습니다.

### CP 복원 대상 확인

로컬 root에서 `codename-server restore --from <아카이브 SHA-256> --recovery-kit <파일>
--storage-file <백업 읽기 구성> --dsn-file <격리 DB DSN> --postgres-tool <pg_restore> --scratch <디렉터리>
--db-logins-file <DB 로그인 구성>`을 실행합니다. `CODENAME_INSTALLATION_ID`를 설정합니다.
복원 DSN과 DBA DSN은 같은 격리 DB를 지정합니다. 복구 키트 JSON에는 `backup_identity`,
`backup_verify_key`, `checkpoint_verify_key`, `master_key_file`, `trust_floor`를 둡니다.
두 검증 키는 Ed25519 공개 키를 소문자 16진수로 기록합니다.
설치 키가 포함된 아카이브는 `--keys-dir`, `--key-api-uid`, `--worker-uid`를 요구합니다.
복원 키트와 백업 읽기 구성 파일은 root 소유 `0400`입니다. 운영 복원에는 ACL, RLS·FORCE,
조직별 행 수를 기록한 서명 매니페스트가 필요합니다. 해당 증거가 없는 이전 백업은 운영 복원을
시작할 수 없으므로 원본이 있는 동안 새 백업을 생성합니다.

DB 로그인 구성은 root 소유 `0400` JSON 파일입니다. `dsn_file`은 대상 DB superuser의 root 소유
`0400` DSN 파일, `directory`는 root 소유이며 역할 UID가 통과 가능한 자격 저장 디렉터리를 지정합니다.
`roles`에 `api`, `worker`, `signer`, `gateway`, `recovery`, `backup`, `migrator`를 등록하고 각각 `uid`와
`previous_login`을 적습니다. 프로세스별 UID는 서로 달라야 하며 도구인 `recovery`, `backup`, `migrator`는
UID 0을 사용합니다. 해당 기반 역할에 기존 로그인이 없으면 `previous_login`을 비웁니다.
PostgreSQL 로그인과 멤버십은 클러스터 전체에 적용되므로 복원에는 격리된 클러스터의 자격을 사용합니다.

복원 전에 대상 DB의 구 로그인에서 CONNECT를 회수하고 세션을 종료합니다. 이전 migrator를
복원 연결에 쓰는 경우 그 연결만 허용합니다. 회전을 시작하면 구 로그인의 LOGIN을 회수하고
세션을 종료한 뒤 잠금을 획득합니다. 복원 초기 상태와 함께 구 멤버십과 비밀번호를 회수하고
새 로그인에 CONNECT를 부여합니다. 명령이 출력한 root 소유 `0755` `databaseCredentials` 디렉터리에서 역할별 `<역할>.dsn`
파일을 사용합니다(해당 UID 소유 `0600`). 역할 프로세스에는 각자 `CODENAME_DATABASE_DSN_FILE`, 로컬 복구 도구에는
`CODENAME_RECOVERY_DATABASE_DSN_FILE`을 설정합니다. 덤프 도구에는 `--dsn-file`과 `--passfile`에
`backup.dsn`과 `backup.passfile`을 전달합니다. 자격을 인수한 뒤 이전 역할 파일을 폐기합니다.

`codename-server restore status`로 대상과 전진 가능 여부를 확인합니다. 새 호스트에서는 같은
목적지의 자격을 `codename-server checkpoint destination set --recovery-kit <file>`로 등록할 수
있습니다. `codename-server restore continue --recovery-kit <file>`는 백업 DB가 가리킨 위치부터
서명된 인계를 따라 체크포인트를 재적용합니다. 독립적으로 보존한 끝 항목이 있으면
`--checkpoint-head <순번:세대:digest>`로 추가 대조합니다.

여러 목적지의 자격이 필요하면 `--checkpoint-destinations <root 소유 0400 JSON 파일>`과
`--backup-credential-file <파일>`을 지정합니다. JSON 배열의 각 원소는 `installation`,
`organization`, `endpoint`, `bucket`, `region`, `account`, `access_key_id`, `secret_key`,
선택 항목 `session_token`을 담습니다. 백업에 기록된 위치에 닿지 않으면
`--checkpoint-fallback <목적지 ID>`를 지정할 수 있습니다. 목적지 ID는 정규화한 HTTPS 엔드포인트,
줄바꿈(LF), 버킷 이름을 순서대로 이은 SHA-256의 소문자 16진수입니다.

노드·공급자 단계에서 `codename-server restore exclude <대상 참조> --reason <사유>`를 실행할 수
있습니다. 각 단계에서 대기 대상이 사라지면 `codename-server restore continue`로 한 단계 전진합니다.

공급자 계정의 `recovery-provider-reissue`가 결과 불명(`Held(result-unknown)`)으로 남아 있으면 제외가
거부됩니다. 공급자 콘솔에서 그 값을 확인·폐기한 뒤 `codename-server restore handover <공급자 대상 참조>
--reason <사유>`로 그 재발급을 수동 인계로 닫습니다. 작업은 `Failed`(`external_manual_handover`)로
끝나고 사유는 설치 감사와 대상 조직 감사에 남습니다. 같은 계정의 다른 재발급이 아직 진행 중이거나
계정이 이미 완료됐으면 거부됩니다. 닫은 뒤 `restore exclude`로 그 계정을 제외합니다.

이전 CP의 정지를 확인한 운영자는 `codename-server restore continue --previous-cp-stopped
--recovery-key <Ed25519 seed> --node-ca <새 CA PEM> --work-key <새 Ed25519 공개 키>`로 신뢰 세대를
전환합니다. 세 파일은 root 소유 `0400`입니다. 서명한 전이와 체크포인트를 함께 커밋합니다.
`awaiting-unlock`에서는 새 세대 관리자 MFA 세션을 확인한 뒤 `codename-server restore unlock
--recovery-key <Ed25519 seed>`를 실행합니다.

체크포인트를 읽거나 검증할 수 없으면 복구가 `checkpoint-unavailable`에 머뭅니다. 검증 가능한
체크포인트가 없으면 `restore continue --recovery-kit <file>` 실행에서 이 상태를 기록합니다.
설치 소유 조직 관리자가 이 단계에서 다시 로그인하고 MFA를 완료한 후, 세션 자격을 root 소유
`0400` 파일에 두고 실행합니다.

```text
codename-server restore unlock --break-glass --recovery-key <file>   --operator-session-file <file> --reason <사유> --db-logins-file <file>
```

로컬 명령은 API 역할의 `CODENAME_DATABASE_DSN_FILE`과 `CODENAME_IDENTITY_KEY_FILE`로 그 세션을 확인합니다.
복원된 세션·API·CI·AI·확인 토큰과 공급자 인증 자격은 폐기합니다. 복구 운영자를 제외한 계정은
비활성화합니다. 영향받은 식별자를 출력하고 설치 감사에 남깁니다. 이어서 신뢰 펜싱, 관리자 MFA,
노드·공급자 정리와 최종 잠금 해제를 진행합니다. 비상 복구 결과의 `databaseCredentials`로
역할별 파일을 다시 지정합니다. 침해 대응에서 이미 잠근 설치의 DB 로그인만 교체하려면 로컬
root로 `codename-server install rotate-db-logins --db-logins-file <file>`을 실행합니다. 복구 역할의
폐기 열 10곳은 한 번만 기록할 수 있으며, 체크포인트 재적용은 변경 후 폐기 상태를 다시 읽습니다.

### 에이전트 로그 스풀

에이전트 세션 파일의 `logSources`에는 `epoch`, `application`, 선택적인 `service`와 `operation`,
`kind`, `directory`, `maxBytes`를 둡니다. 로컬 수집기를 연결할 때는 스풀 디렉터리 안의 `localSocket`도
지정합니다. 수집기는 연결마다 시간과 본문 항목(`At`, `Text`)의 JSON 배열 하나를 한 줄로 보내고 줄 끝(`\n`)으로
끝맺은 뒤, `ok\n` 응답을 연결이 닫힐 때까지 읽습니다. 에이전트는 줄 끝까지 읽은 뒤에만 디코드·스풀 기록·응답을
하고 연결을 닫습니다. 줄 끝 없이 쓰기 방향을 닫거나 2초 안에 줄 끝이 오지 않거나, 줄 끝까지 64 KiB를 넘거나,
줄 끝을 읽을 때 그 뒤의 바이트가 같은 읽기에 이미 함께 도착해 있거나, 줄이 배열 하나로 디코드되지 않거나 항목이
0개이거나 64개를 넘으면 응답 없이 닫고 그 요청은 스풀에 남기지 않습니다. 줄 끝 뒤에 늦게 도착한 바이트는 읽지
않으므로 수집기는 요청 한 줄 뒤에 아무것도 보내지 않습니다. 수집기는 `ok`를 받지 못한 요청을 기록되지 않은 것으로 보고 다시 보냅니다.

worker의 `CODENAME_LOG_SOURCES_FILE`에는 같은 소스의 `organization`, `agent`, `epoch`, `application`,
`service`, `operation`, `kind`를 등록합니다. `CODENAME_LOG_INTAKE_SOCKET`과 `CODENAME_LOG_GATEWAY_UID`가
게이트웨이에서 오는 연결을 제한합니다. 게이트웨이 조립의 `GatewayConfig.LogSocket`은 이 소켓과 worker UID를
사용합니다. 스풀을 새로 만들 때는 양쪽 설정에 새로운 `epoch`를 배정합니다.

### 중복 신원 격리 해제

조직 관리자는 에이전트 조회에 표시되는 두 연결의 주소와 인증서 지문을 확인한다.
유효 인증서 노드는 `releaseAgentQuarantine`에 확인한 `incidentId`와 이 요청에 결속한 사람 MFA 증명을 보낸다.
만료 복귀 요청은 `approveEnrollment`에 해당 등록 항목의 `incidentId`를 함께 보내면 승인 거래에서 격리도 해제한다.

### 런타임 피어와 클러스터 검증

에지 구성의 `peers`는 고정 IP와 포트 쌍을 허용합니다. Docker가 포트를 할당하는 업링크에는 `peerRanges`에 피어의 사설 IP와 허용 포트 범위(`address`, `first`, `last`)를 지정합니다. 에지는 서명에 포함된 백엔드만 이 범위 안에서 사용합니다. 에지 에이전트와 같은 네트워크 네임스페이스의 Traefik에는 `--api.insecure=true --entrypoints.traefik.address=127.0.0.1:8080`을 적용하고 관리 포트는 게시하지 않습니다.

클러스터 검증은 커넥터가 자기 서비스 계정으로 수행합니다. 커넥터는 쓰기마다 같은 검사를 먼저 실행하고, 검사에 실패한 대상의 쓰기를 `E-RUN-002`로 거부합니다. Kubernetes 토큰과 kubeconfig는 커넥터에만 두고 CP 호스트에는 두지 않습니다. API는 `CODENAME_API_CLUSTER_REGISTRY_FILE`이 설정돼 있으면 그 파일을 열지 않고 시작을 거부합니다. 커넥터의 검증 결과를 CP로 보내는 경로가 연결되기 전까지 `cluster verify`는 `E-PLATFORM-002`를 반환합니다. 검사 실패를 뜻하는 `E-RUN-002`와는 구분됩니다.
