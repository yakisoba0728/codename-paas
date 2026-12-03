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
`CODENAME_PROVIDER_MATERIAL_WORKER_UID`에 worker UID, `CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE`에
`connector`·`tailnet-join` 용도의 age 공개 수신 키를 담은 JSON 객체 파일 경로를 설정한다.

비공개 OCI 아티팩트 검증은 API와 worker에 같은 `CODENAME_REGISTRY_INSPECTION_SOCKET`을 설정해 켠다.
기본 배치 디렉터리는 `/run/codename/registry-inspection/`이다. API에는
`CODENAME_REGISTRY_INSPECTION_WORKER_UID`, worker에는 `CODENAME_REGISTRY_INSPECTION_API_UID`로
상대 역할의 UID를 설정한다. worker는 시작 시 소유 UID와 `0400` 모드를 확인한 뒤 `CODENAME_SECRET_MASTER_KEY_FILE`의
age 설치 개인키와 `CODENAME_SECRET_WRAPPED_KEYS_FILE`의 용도별 감싼 키 목록을 사용한다.
목록은 `purpose`, 용도 키의 `key_id`, `wrapped`(`KeyID`는 마스터 키 ID, `Data`는 base64 암호문),
`active`를 가진 JSON 배열이다. 용도마다 활성 키 하나와 은퇴 키를 보관한다.
API는 `CODENAME_SECRET_RECIPIENTS_FILE`의 용도별 공개 수신 키 지도를 시작 시 읽는다. 이 파일은 API 소유의
`0400`이다. 검증 소켓을 사용하면 worker를 먼저 시작한다. API는 시작 시 전체 활성 키 ID를 대조하고,
worker는 같은 목록을 제시한 검증 요청만 처리한다. 키 교체 후 두 역할을 다시 시작해 새 파일을 읽힌다.
Basic 자격은 `사용자명:비밀번호` 형식의 쓰기 전용 비밀 값으로 등록한다.
등록한 레지스트리의 HTTPS 출처와 저장소 안에서만 자격을 사용한다.
