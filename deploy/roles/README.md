# 컨트롤 플레인 역할 권한

`codename.conf`는 systemd-sysusers 입력이며 `codename-tmpfiles.conf`는 systemd-tmpfiles 입력이다.
역할별 계정은 독립 UID와 기본 그룹을 사용한다. 계정 생성 후 시스템에서 조회한 UID를 IPC 상대 UID로 설정한다.
공통 서비스 템플릿과 인스턴스별 drop-in은 함께 배치한다.

| 역할 | 자격 파일 경로 | Unix 소켓 |
| --- | --- | --- |
| api | `/etc/codename/api/`의 전용 DB 자격, 관리 TLS 키 | `/run/codename/bootstrap/` 및 `/run/codename/intake/enrollment.sock` 및 `/run/codename/provider-material/accept.sock` 소유, 레지스트리 검증 소켓 연결 |
| gateway | `/etc/codename/gateway/`의 전용 DB 자격, 서버 TLS 키, 노드 CA 공개 인증서 | 등록 접수·세션 권한 소켓 연결 |
| worker | `/etc/codename/worker/`의 전용 DB 자격 | 서명·공급자 암호문 접수 소켓 연결, `/run/codename/registry-inspection/` 소켓 소유 |
| signer | `/etc/codename/signer/`의 전용 DB 자격, 작업 서명 seed, 노드 CA 개인키 | 작업 서명·세션 권한 소켓 소유 |

개인키는 해당 역할 소유의 `0400` 파일, DB 자격은 해당 역할 소유의 `0600` 파일로 배치한다. 작업 서명 seed는 raw Ed25519 32바이트 형식이다.
소켓은 `0660`이고 상위 setgid 디렉터리가 전용 그룹을 상속시킨다.
등록 접수는 gateway UID, 작업 서명과 공급자 암호문 접수는 worker UID만 받아들인다. 클라이언트도 서버 UID를 확인한다.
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

독립 운영 리스너에는 gateway의 `CODENAME_INSTALLATION_ID`, `CODENAME_DATABASE_DSN_FILE`,
`CODENAME_GATEWAY_CERT_FILE`, `CODENAME_GATEWAY_KEY_FILE`, `CODENAME_GATEWAY_NODE_CA_FILE`을 설정한다.
`CODENAME_GATEWAY_LISTEN_ADDRESS`를 생략하면 7443에서 수신한다. gateway와 signer에는 같은
`CODENAME_GATEWAY_SIGNER_SOCKET` 경로(기본 배치 디렉터리 `/run/codename/gateway-session/`)와
호환 버전 `CODENAME_GATEWAY_AGENT_VERSION`을 설정한다. gateway에는 `CODENAME_GATEWAY_SIGNER_UID`,
signer에는 `CODENAME_GATEWAY_SIGNER_GATEWAY_UID`를 설정한다. signer는
`CODENAME_WORK_SIGNING_SEED_FILE`과 signer DB 역할로 노드 신원, 저널, 임대와 영수증 ACK를 확인한다.
gateway의 PostgreSQL 역할은 영수증 수신함에 INSERT만 한다.

API의 공급자 접수 소켓을 켜려면 `CODENAME_PROVIDER_MATERIAL_SOCKET`에 소켓 경로,
`CODENAME_PROVIDER_MATERIAL_WORKER_UID`에 worker UID, `CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE`에
`connector`·`tailnet-join` 용도의 age 공개 수신 키를 담은 JSON 객체 파일 경로를 설정한다.

비공개 OCI 아티팩트 검증은 API와 worker에 같은 `CODENAME_REGISTRY_INSPECTION_SOCKET`을 설정해 켠다.
기본 배치 디렉터리는 `/run/codename/registry-inspection/`이다. API에는
`CODENAME_REGISTRY_INSPECTION_WORKER_UID`, worker에는 `CODENAME_REGISTRY_INSPECTION_API_UID`로
상대 역할의 UID를 설정한다. worker는 전용 `0400` 파일인 `CODENAME_SECRET_MASTER_KEY_FILE`의
age 설치 개인키와 `CODENAME_REGISTRY_PULL_KEYS_FILE`의 감싼 `registry-pull` 키 배열
(`KeyID`, base64 `Data`)을 사용한다. API의 `CODENAME_SECRET_RECIPIENTS_FILE`에 있는
`registry-pull` 공개 수신 키는 이 배열의 활성 키와 일치해야 한다.
Basic 자격은 `사용자명:비밀번호` 형식의 쓰기 전용 비밀 값으로 등록한다.
등록한 레지스트리의 HTTPS 출처와 저장소 안에서만 자격을 사용한다.

### 설치 비밀 키

첫 관리자 설정 전에 로컬 root에서 `codename-server init --api-uid <uid> --worker-uid <uid>
--recovery-kit-file <절대경로>`를 실행한다. 기본 키 디렉터리는 `/etc/codename`이며
`--keys-dir`로 기존 root 소유 디렉터리를 지정할 수 있다. 마스터 키와 감싼 키 목록은 worker 소유
`0400`이고 수신 키 파일은 API 소유 `0400`이다. 환경 변수
`CODENAME_SECRET_MASTER_KEY_FILE`, `CODENAME_SECRET_WRAPPED_KEYS_FILE`,
`CODENAME_SECRET_RECIPIENTS_FILE`에 각 파일 경로를 지정한다.
`keys check`는 같은 UID와 디렉터리 옵션을 받는다. `keys rotate --purpose <용도>`는 새 키를 활성화하고
이전 키를 은퇴 키로 보존한다.

### 설치 백업 생성과 검증

설치 UUID를 사용해 기존 River 스키마와 `db/river-access.sql`을 적용합니다. worker의
`CODENAME_BACKUP_EXECUTOR_SOCKET`에는 로컬 실행기 소켓의 기본 경로를, `CODENAME_BACKUP_KEY_FILE`에는
봉인된 `backup` 자격 증명을 열 전용 age 키 파일을 지정합니다. `CODENAME_BACKUP_PROBE_SOCKET`을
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
  16진수 공개 검증 키, 독립적인 S3 읽기 자격을 제공합니다. 검증이 끝난 리허설 DB는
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
새 로그인에 CONNECT를 부여합니다. 명령이 출력한 `databaseCredentials` 디렉터리에서 역할별 `<역할>.dsn`
파일을 사용합니다. 역할 프로세스에는 각자 `CODENAME_DATABASE_DSN_FILE`, 로컬 복구 도구에는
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
지정합니다. 수집기는 시간과 본문을 포함하는 JSON 배열(`At`, `Text`)을 한 번 보내고 `ok` 응답을 기다립니다.

worker의 `CODENAME_LOG_SOURCES_FILE`에는 같은 소스의 `organization`, `agent`, `epoch`, `application`,
`service`, `operation`, `kind`를 등록합니다. `CODENAME_LOG_INTAKE_SOCKET`과 `CODENAME_LOG_GATEWAY_UID`가
게이트웨이에서 오는 연결을 제한합니다. 게이트웨이 조립의 `GatewayConfig.LogSocket`은 이 소켓과 worker UID를
사용합니다. 스풀을 새로 만들 때는 양쪽 설정에 새로운 `epoch`를 배정합니다.
