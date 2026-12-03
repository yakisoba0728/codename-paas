# 컨트롤 플레인 역할 권한

`codename.conf`는 systemd-sysusers 입력이며 `codename-tmpfiles.conf`는 systemd-tmpfiles 입력이다.
역할별 계정은 독립 UID와 기본 그룹을 사용한다. 계정 생성 후 시스템에서 조회한 UID를 IPC 상대 UID로 설정한다.
공통 서비스 템플릿과 인스턴스별 drop-in은 함께 배치한다.

| 역할 | 자격 파일 경로 | Unix 소켓 |
| --- | --- | --- |
| api | `/etc/codename/api/`의 전용 DB 자격, 관리 TLS 키 | `/run/codename/bootstrap/` 및 `/run/codename/provider-material/accept.sock` 소유 |
| gateway | `/etc/codename/gateway/`의 전용 DB 자격, 서버 TLS 키, 노드 CA 공개 인증서 | signer의 등록·세션 권위 소켓 연결 |
| worker | `/etc/codename/worker/`의 전용 DB 자격 | 서명·공급자 암호문 접수 소켓 연결 |
| signer | `/etc/codename/signer/`의 전용 DB 자격, 작업 서명 seed, 노드 CA 개인키 | `/run/codename/sign/work.sock` 및 `/run/codename/session/agent.sock` 소유 |

개인키와 DB 자격은 해당 역할 소유의 `0400` 파일로 배치한다. 작업 서명 seed는 raw Ed25519 32바이트 형식이다.
소켓은 `0660`이고 상위 setgid 디렉터리가 전용 그룹을 상속시킨다.
등록 접수와 세션 권위는 signer가 제공하며 gateway UID, 작업 서명과 공급자 암호문 접수는 worker UID만 받아들인다. 클라이언트도 서버 UID를 확인한다.
관리자 초기화 소켓은 API 전용 디렉터리에 별도로 둔다.

`db/roles.sql`의 NOLOGIN 역할을 사용한다. 각 프로세스에는 별도의 NOINHERIT 로그인과 고유 자격을 발급한다.
각 로그인에는 대응 `codename_<role>` 멤버십만 `WITH INHERIT FALSE, SET TRUE`로 부여한다.
마이그레이션과 초기 시드 자격은 런타임에 배치하지 않는다.

worker, gateway, signer 서비스는 `/etc/codename/<role>/server.json`을 읽는다. 별도 파일을 쓸 때는 `CODENAME_ROLE_CONFIG`로 절대 경로를 지정한다.
각 JSON에는 `Installation`과 `DatabaseDSNFile`이 필요하다. 역할 설정과 DB 자격 파일은 해당 역할 또는 root 소유의 `0400` 또는 `0600` 파일로 둔다.
Unix 소켓 설정에는 절대 `Path`와 상대 프로세스의 `PeerUID`를 지정한다.

| 역할 | 추가 설정 |
| --- | --- |
| worker | `WorkerPrincipal`, `WorkerSocket`. 체크포인트 복제를 함께 실행하려면 `CheckpointReplication`을 켠다. |
| gateway | `Listen`은 7443 운영 리스너, `EnrollmentListen`은 7444 등록과 복귀 리스너의 주소다. `TLSCertificate`, `TLSKey`, `NodeCA`, `GatewaySocket`을 지정한다. |
| signer | `SigningSeed`, `SigningKeyID`, `NodeCA`, `WorkerSocket`, `GatewaySocket`. 인증서 발급과 갱신용 `NodeCAKey`는 signer 소유 32바이트 Ed25519 seed 파일이다. 초기 등록 토큰을 검증하려면 발급자가 쓰는 용도별 MAC 키를 signer 읽기 전용 `EnrollmentTokenKey`에 두며 인증서와 작업 서명 seed는 분리한다. |

체크포인트 복제 전용 실행은 `CODENAME_CHECKPOINT_WORKER_ONLY=1`로 선택한다. 일반 worker는 River에서 승인된 작업을 수신한다.

API 서비스는 `/etc/codename/api/environment`에 `CODENAME_INSTALLATION_ID`, `CODENAME_DATABASE_DSN_FILE`,
`CODENAME_IDENTITY_KEY_FILE`, `CODENAME_MANAGEMENT_ADDRESS`, `CODENAME_BOOTSTRAP_SOCKET`을 설정한다.
관리 출처와 접근 프로필은 설치 행에서 읽는다. 로컬 TLS를 쓰면 `CODENAME_MANAGEMENT_CERT_FILE`과
`CODENAME_MANAGEMENT_KEY_FILE`을 지정한다.

등록된 Docker 에이전트에는 기존 `CODENAME_AGENT_RUNTIME_CONFIG_JSON`과 함께 `CODENAME_AGENT_SESSION_CONFIG`로
세션 설정 파일의 절대 경로를 지정한다. 세션 JSON에는 `Identity`, `Certificate`, `CA`, `CAFingerprint`, `Journal`,
`InstallationID`, `OrganizationID`, `AgentID`, `TargetID`, `EnrollmentGeneration`, `TrustGeneration`,
`SigningKeyID`, `SigningPublicKey`가 들어간다. 지문과 공개 키는 소문자 16진수 형식이다.

승인된 OCI 리비전과 단일 Docker 배치의 `EnsureRevision`은 River에서 worker로 들어온다.
`bootstrap.DeploymentIssuer.IssueDeploymentStep`은 R4에서 승인하고 임대한 `ApprovedDeploymentStep`을 받아 PostgreSQL에 의도를 기록하고 `ports.WorkSigner.SignApprovedStep`을 호출한다. signer는 독립 근거를 다시 계산한 후 봉투를 기록한다. gateway 전달과 worker 영수증 검증은 그 봉투와 수신함을 사용한다.

만료 복귀를 켜려면 에이전트 세션에 `EnrollmentAddress`와 소유자 전용 `ReturnDirectory`를 설정한다. 에이전트는 복귀 키와 CSR을 먼저 보존하며 `return-request.json`에 운영자 확인용 지문을 기록한다. 승인이 소비되면 새 등록 세대 인증서로 연결을 다시 맺는다. 승인 거래를 호출하는 관리 경로는 해당 역할의 승인 인터페이스에서 구성한다.

API의 공급자 접수 소켓을 켜려면 `CODENAME_PROVIDER_MATERIAL_SOCKET`에 소켓 경로,
`CODENAME_PROVIDER_MATERIAL_WORKER_UID`에 worker UID, `CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE`에
`connector`·`tailnet-join` 용도의 age 공개 수신 키를 담은 JSON 객체 파일 경로를 설정한다.
