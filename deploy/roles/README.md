# 컨트롤 플레인 역할 권한

`codename.conf`는 systemd-sysusers 입력이며 `codename-tmpfiles.conf`는 systemd-tmpfiles 입력이다.
역할별 계정은 독립 UID와 기본 그룹을 사용한다. 계정 생성 후 시스템에서 조회한 UID를 IPC 상대 UID로 설정한다.
공통 서비스 템플릿과 인스턴스별 drop-in은 함께 배치한다.

| 역할 | 자격 파일 경로 | Unix 소켓 |
| --- | --- | --- |
| api | `/etc/codename/api/`의 전용 DB 자격, 관리 TLS 키 | `/run/codename/bootstrap/` 및 `/run/codename/intake/enrollment.sock` 및 `/run/codename/provider-material/accept.sock` 소유, 레지스트리 검증 소켓 연결 |
| gateway | `/etc/codename/gateway/`의 전용 DB 자격, 서버 TLS 키, 노드 CA 공개 인증서 | 등록 접수 소켓 연결 |
| worker | `/etc/codename/worker/`의 전용 DB 자격 | 서명·공급자 암호문 접수 소켓 연결, `/run/codename/registry-inspection/` 소켓 소유 |
| signer | `/etc/codename/signer/`의 전용 DB 자격, 작업 서명 seed, 노드 CA 개인키 | `/run/codename/sign/work.sock` 소유 |

개인키와 DB 자격은 해당 역할 소유의 `0400` 파일로 배치한다. 작업 서명 seed는 raw Ed25519 32바이트 형식이다.
소켓은 `0660`이고 상위 setgid 디렉터리가 전용 그룹을 상속시킨다.
등록 접수는 gateway UID, 작업 서명과 공급자 암호문 접수는 worker UID만 받아들인다. 클라이언트도 서버 UID를 확인한다.
관리자 초기화 소켓은 API 전용 디렉터리에 별도로 둔다.

`db/roles.sql`의 NOLOGIN 역할을 사용한다. 각 프로세스에는 별도의 NOINHERIT 로그인과 고유 자격을 발급한다.
DB를 준비할 때는 `db/roles.sql`, `db/database-access.sql` 순서로 실행한다.
새 설치에서는 `db/new-install-schemas.sql`을 이어서 실행한다. 복원에서는 아카이브가 스키마를 생성한다.
각 로그인에는 대응 `codename_<role>` 멤버십만 `WITH INHERIT FALSE, SET TRUE`로 부여한다.
마이그레이션과 초기 시드 자격은 런타임에 배치하지 않는다.

현재 바이너리의 역할 분기는 IR-0 부팅 스모크를 실행한다. 이 배치 파일의 활성화에는
제품 CLI의 역할 조립과 signer·worker·gateway의 영속 저장소 및 세션 포트 연결이 필요하다.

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

### 런타임 피어와 클러스터 검증

에지 구성의 `peers`는 고정 IP와 포트 쌍을 허용합니다. Docker가 포트를 할당하는 업링크에는 `peerRanges`에 피어의 사설 IP와 허용 포트 범위(`address`, `first`, `last`)를 지정합니다. 에지는 서명에 포함된 백엔드만 이 범위 안에서 사용합니다. 에지 에이전트와 같은 네트워크 네임스페이스의 Traefik에는 `--api.insecure=true --entrypoints.traefik.address=127.0.0.1:8080`을 적용하고 관리 포트는 게시하지 않습니다.

API의 `CODENAME_API_CLUSTER_REGISTRY_FILE`은 권한 0600인 JSON 배열입니다. 등록마다 `Organization`, `Cluster`, `Target`, `Connector`, 제한된 서비스 계정의 `Account`, 승인된 `Routing`과 만료 시각을 담은 `Evidence`를 설정합니다. `Account`는 CA와 토큰의 파일 경로를 사용합니다. API는 요청 조직의 등록과 현재 커넥터 자격을 대조한 뒤, 서버 바이너리와 같은 디렉터리에 설치한 `codename-agent verify-cluster`로 능력을 검사합니다. 이 명령은 제한 서비스 계정으로 접속합니다. 등록한 클러스터의 검증 구성이 없거나 검사에 실패하면 `E-RUN-002`를 반환합니다.
