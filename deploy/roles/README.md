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
각 로그인에는 대응 `codename_<role>` 멤버십만 `WITH INHERIT FALSE, SET TRUE`로 부여한다.
마이그레이션과 초기 시드 자격은 런타임에 배치하지 않는다.

현재 바이너리의 역할 분기는 IR-0 부팅 스모크를 실행한다. 이 배치 파일의 활성화에는
제품 CLI의 역할 조립과 signer·worker·gateway의 영속 저장소 및 세션 포트 연결이 필요하다.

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
