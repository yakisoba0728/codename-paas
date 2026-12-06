# IR-0 서비스 골격

`codename-server@.service`는 `api`, `gateway`, `worker`, `signer` 인스턴스마다 별도 비root 사용자로 실행한다. 바이너리 경로는 `/usr/local/bin`으로 가정한다. `codename-agent.service`는 `/etc/codename/agent.env`의 `CODENAME_GATEWAY`에 HTTPS 원본 주소를 받는다.

이 서비스는 구성 검증과 종료 신호 처리를 확인하는 용도다. DB 자격, 키 마운트, 리스너와 에이전트의 mTLS는 역할 배선 회차에서 연결한다.

## 전용 빌더 에이전트

등록과 서비스 기동 전에 저장소 루트에서 다음 명령으로 고정 시스템 사용자와 그룹 `codename-builder`를 만든다. 이 계정은 로그인할 수 없으며, 시스템 D-Bus에서 firewalld 재적재 신호를 구독할 때 사용할 UID를 제공한다. 전용 Docker 소켓은 `docker` 그룹이 접근할 수 있게 설정한다. 유닛은 서비스 프로세스에 `docker` 보조 그룹을 부여한다.

```sh
sudo install -D -m 0644 deploy/sysusers.d/codename-builder.conf /etc/sysusers.d/codename-builder.conf
sudo systemd-sysusers /etc/sysusers.d/codename-builder.conf
```

`DynamicUser=yes`를 쓰던 설치에서는 기존 빌더 서비스를 중지한 뒤 계정을 만들고 새 유닛을 설치한다. 기본 배치에서는 `/var/lib/codename-builder`가 `/var/lib/private/codename-builder`를 가리키는 심링크이고 두 경로가 같은 마운트 안에 있다. 이 경우 `systemctl daemon-reload` 후 서비스 기동 시 systemd가 기존 상태를 `/var/lib/codename-builder`로 옮기고 고정 계정 소유로 설정한다. 기존 등록 세션과 런타임 설정의 경로는 이어서 사용한다. 별도의 쓰기 허용 경로에 `artifactDir`을 둔 경우 서비스 기동 전에 그 디렉터리와 기존 아티팩트의 소유권을 새 계정으로 옮긴다.

별도 파일시스템이나 bind 마운트에 기존 상태를 둔 설치는 서비스가 중지된 상태에서 옮긴다. `sudo namei -l /var/lib/private/codename-builder /var/lib/codename-builder`로 기존 링크와 실제 상태 경로를 확인하고, 존재하는 각 경로에 `findmnt -T <경로>`를 실행해 마운트와 원본을 확인한다. 새 `/var/lib/codename-builder`는 실제 디렉터리나 마운트 지점이어야 한다. 기존 경로를 가리키는 심링크가 있으면 링크만 제거한 뒤 대상 마운트를 준비한다. 동일한 상태 볼륨을 재마운트할 때는 `/etc/fstab` 또는 mount 유닛의 경로도 바꾼다. 다른 볼륨으로 옮길 때는 세션·인증서·키·저널을 포함한 전체 상태를 모드와 함께 복사하고 기동 확인까지 원본을 보관한다.

대상 마운트를 확인한 뒤 `sudo find /var/lib/codename-builder -xdev -exec chown -h codename-builder:codename-builder {} +`로 고정 계정 소유로 바꾼다. `sudo stat -c '%U:%G %a %F %n' /var/lib/codename-builder`에서 `codename-builder:codename-builder` 소유의 `700` 디렉터리인지 확인한다. `sudo find /var/lib/codename-builder -xdev \( ! -user codename-builder -o ! -group codename-builder \) -print`에 소유자가 다른 항목이 없고, 서비스 계정으로 `enrollmentFile`과 설정이 참조하는 내부 파일을 읽을 수 있는지 확인한 뒤 서비스를 시작한다. 새 유닛에서 세션이 다시 열리는지는 `journalctl -u codename-builder.service`에서 확인한다.

전용 빌더 호스트에서는 `codename-builder.service`가 `/etc/codename/builder.env`의 `CODENAME_GATEWAY`와 `CODENAME_AGENT_RUNTIME_CONFIG_JSON`을 읽는다. 런타임 구성에 `role: "builder"`, `runtime: "docker"`, 설치 및 대상 ID, 전용 Docker의 `dockerSocket`, 등록을 마친 세션 파일의 절대 경로인 `enrollmentFile`을 지정한다. `builder`에는 `dockerPath`, `artifactDir`과 `egress`가 필요하다. `egress.dns`는 공개 DNS IPv4 주소이며 `egress.protected`에는 관리·CP·노드 수신기의 모든 IPv4 대역을 넣는다. 필요한 경우에만 `egress.privateRegistries`에 승인된 IPv4:포트 목록을 지정한다.

등록 구성에는 `Role: "builder"`를 지정한다. `ReturnDirectory`는 서비스 상태 디렉터리인 `/var/lib/codename-builder`로 설정하고, 인증서·신원 키·저널 경로를 그 아래에 둔다. 세션 구성의 `InstallationID`와 `TargetID`는 런타임 구성의 ID와 일치해야 한다. 관리 API에서 해당 대상의 `builder` 역할 등록 토큰을 발급받아 서비스 사용자로 `codename-agent enroll --bootstrap-config /etc/codename/builder-session.json`을 실행한다. 등록 명령에만 `CODENAME_AGENT_SESSION_CONFIG`를 `enrollmentFile`과 같은 경로로 지정하고 토큰은 표준 입력으로 전달한다. 일회성 systemd 서비스에서 등록할 때는 `User=codename-builder`, `Group=codename-builder`, `StateDirectory=codename-builder`, `StateDirectoryMode=0700`을 지정한다. 등록 서비스에도 `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, `RemoveIPC=yes`를 적용한다. 운영자가 명령이 출력한 지문을 승인하면 세션 파일과 봉인 키가 상태 디렉터리에 저장된다. 에이전트가 그 상태에서 현재 봉인 키를 읽으므로 런타임에는 `agentId`, `journalPath`, `session`, `sealingKeyFile`, `sealingPublicKey`를 지정하지 않는다.

`artifactDir`은 서비스 소유의 0700 디렉터리이며, 여유 공간 판정에 출력과 캐시를 모두 반영할 수 있도록 Docker 데이터와 같은 파일시스템에 둔다. 빌드 소스 체크아웃은 `TMPDIR` 아래에 만들어지고 호스트 Docker 엔진이 이를 bind 마운트한다. 서비스의 `PrivateTmp=yes` 때문에 `/tmp`는 엔진에서 보이지 않으므로, 유닛은 `TMPDIR`을 상태 디렉터리의 `tmp`(0700, `/var/lib/codename-builder/tmp`)로 지정한다. `builder.env`에서 `TMPDIR`을 `/tmp`나 `/var/tmp` 아래로 바꾸지 않는다. systemd는 빌더 에이전트가 실패하면 재기동한다. 에이전트는 이전 세션을 정리하고 중단된 시도의 저널을 닫은 뒤 두 격리 층을 확인할 때까지 빌드를 보류한다.

서비스를 시작하기 전에 런타임 구성의 `dockerSocket`이 가리키는 전용 Docker 엔진에 아래 두 이미지를 적재한다. `<빌더 Docker 소켓 절대 경로>`는 실제 경로로 바꾼다. 빌더는 실행 중 이미지를 자동으로 가져오지 않는다.

```sh
docker --host='unix://<빌더 Docker 소켓 절대 경로>' pull docker.io/moby/buildkit:v0.35.1-rootless@sha256:7d02292556e66feea6d2d89b7ec143503b57e4f59a4efc6b7ece8547e4d3e5be
docker --host='unix://<빌더 Docker 소켓 절대 경로>' pull docker.io/library/docker:29.10.1-dind@sha256:788c403e819858c41171119a6fa32ac79431d3ea5b50596a9712a5a7db5a1679
```

에이전트는 기동할 때 작업 세션을 열기 전에 사전 점검을 한다. 두 이미지가 전용 엔진에 있는지 확인하고, 빌드 컨테이너와 같은 사용자·보안 옵션(`--init` 포함)으로 BuildKit 이미지의 `rootlesskit`을 한 번 실행한다. 점검이 실패하면 빌드를 보류한 채 종료하고 `journalctl -u codename-builder.service`에 원인과 조치 방법을 남긴다. 에이전트는 이미지를 받거나 커널 설정을 바꾸지 않는다.

Ubuntu 23.10 이후는 `kernel.apparmor_restrict_unprivileged_userns=1`이 기본값이다. 이 값에서도 `apparmor` 패키지의 `rootlesskit` 프로필(`/etc/apparmor.d/rootlesskit`)이 적재되어 있으면 사전 점검을 통과한다. 프로필이 없어 점검이 실패하면 관리자가 프로필을 설치하고 적재하거나(`sudo apparmor_parser -r /etc/apparmor.d/rootlesskit`), 전용 빌더 호스트에 한해 `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`을 적용하고 같은 값을 `/etc/sysctl.d/`에 유지한다. 조치한 뒤 서비스를 다시 시작한다.

빌드가 실패하면 에이전트가 운영 ID, 단계, 오류 코드와 함께 실패한 BuildKit 명령(`buildctl prune`, `buildctl build` 등)의 표준 오류 끝부분을 같은 저널에 남긴다. 빌드 secret 값과 자격 증명 형식은 가린다.

빌드 전 캐시 정리(`buildctl prune`)가 실패하면 에이전트는 같은 빌드 컨테이너의 BuildKit을 한 번 다시 시작한다. 정전 같은 비정상 종료 뒤 첫 정리가 손상된 캐시 기록에서 실패하는 경우를 복구하기 위해서다. 다시 시작한 뒤 네트워크 필터를 다시 확인하고 정리를 재시도한다. 저널에는 `builder cache prune failed, restarting BuildKit once`와 실패한 정리의 표준 오류가 남는다. 재시도도 실패하면 빌드는 이전과 같이 `E-RUN-002`로 끝나고 제어 평면이 5분 뒤 다시 시도한다.

## 공급자 worker

`CODENAME_PROVIDER_MATERIAL_SOCKET`을 지정하면 기본 `worker`가 공급자용 River 큐를 함께 처리한다. worker 역할 JSON의 `WorkerPrincipal`을 사용하며 환경에는 `CODENAME_PROVIDER_MATERIAL_API_UID`와 공통 키 파일 변수 `CODENAME_SECRET_MASTER_KEY_FILE`, `CODENAME_SECRET_KEYS_FILE`을 지정한다. API에는 같은 소켓 경로와 `CODENAME_PROVIDER_MATERIAL_WORKER_UID`를 지정한다. 커넥터 토큰과 tailnet 가입 키 발급은 `CODENAME_SECRET_RECIPIENTS_FILE`의 `connector`·`tailnet-join` 수신 키를 사용한다.

키 파일의 형식과 소유·모드는 `deploy/roles/README.md`를 따른다. worker가 가입 키 수령 요청도 맡으면 `CODENAME_TAILNET_CLAIM_SOCKET`과 `CODENAME_TAILNET_CLAIM_API_UID`를 추가한다.

### Docker 에지 터널

- worker의 `CODENAME_TUNNEL_CONNECTOR_EDGE_FILE`은 `Organization`, `Group`, `Server` UUID와 Cloudflare가 관측하는 에지 공인 IP `Origin`을 담은 전용 JSON이다. `CODENAME_EDGE_SIGNER_SOCKET`과 `CODENAME_EDGE_SIGNER_UID`는 signer IPC를, `CODENAME_EDGE_WORK_SOCKET`과 `CODENAME_EDGE_WORK_GATEWAY_UID`는 gateway IPC를 지정한다.
- 실행기가 없으면 연산은 `RetryWait`에서 1·2·4·8·15분 간격으로 최대 8회 기다린다. 예산이 소진되면 `platform_executor_unavailable`로 실패하고, 실행 효과가 없는 라우트의 대기 변경을 해제한다. 실행 효과가 있었을 수 있는 라우트는 `Held(result-unknown)`에서 확인을 기다린다.
- gateway 역할 구성의 `EdgeRelay`에 같은 작업 소켓과 worker UID(`Path`, `PeerUID`)를 지정한다. signer의 worker용 소켓은 커넥터 서명 요청도 처리한다. gateway는 에지의 mTLS 작업 스트림으로 서명 봉투를 보낸다.
- 에지 에이전트의 런타임 구성에서 `dockerSocket`을 로컬 루트리스 Docker 소켓으로 지정한다. `edge.connector`의 `groupId`, `serverId`, `network`는 각각 에지 그룹, 배치 그룹의 에지 서버, Traefik의 로컬 브리지다. 빌더와 같은 등록 절차에서 역할을 `edge`로 지정한 뒤 런타임의 `enrollmentFile`에 완료된 세션 파일을 지정한다. 기존 설치에서 별도로 배치한 봉인 키는 복귀가 확정된 뒤 에이전트가 정리한다. 에이전트가 소유하고 다른 사용자가 쓸 수 없는 디렉터리 밖에 있거나 파일을 에이전트가 안전하게 제거할 수 없으면 새 세션은 대기한다. 설치 운영자가 이전 키 파일을 정리한 뒤 에이전트를 다시 시작한다.
- 에지의 `codename-agent.service`는 루트리스 Docker와 같은 고정 사용자·그룹으로 실행한다. 해당 유닛의 `DynamicUser=no`, `User=`, `Group=`을 설정하고 `codename-agent-edge.conf`를 `/etc/systemd/system/codename-agent.service.d/edge.conf`에 설치한다. `/run`이 `tmpfs`인지 `findmnt -T /run -no FSTYPE`으로 확인하고, `edge.connector.tokenDirectory`를 `/run/codename-edge/tokens`로 지정한다. `PrivateTmp=yes`에서 `/tmp`와 `/var/tmp`의 서비스 경로는 Docker가 보는 경로와 다르다. 두 프로세스가 같은 경로를 보는 `/run` 아래에 서비스가 토큰 디렉터리를 만든다. 서비스가 재시작되는 동안에도 실행 중인 Docker 컨테이너가 이 마운트를 쓸 수 있다. 소켓과 버전 고정 cloudflared 이미지를 준비한 뒤 `systemctl daemon-reload`로 설정을 읽어들인다.
- 커넥터 토큰은 등록 키에 봉인해 전달한다. 에이전트는 서명과 터널·노드 결속을 검증한 뒤 같은 사용자로 실행한 에이전트 하위 프로세스의 표준 입력으로 토큰을 전달한다. 하위 프로세스는 `0700` tmpfs 디렉터리에 버전별 파일을 쓰고, 에이전트는 읽기 전용 마운트와 로그 드라이버 `none`으로 커넥터를 시작한다. 에지가 다시 연결되면 worker는 현재 연결된 세대의 토큰을 새 세션에 다시 봉인한다.


## 외부 CI의 OCI digest 배포

API에 `CODENAME_SUPPLY_INTAKE=1`, `CODENAME_GITHUB_INTAKE_SOCKET`, `CODENAME_GITHUB_WORKER_UID`를 지정한다. worker 역할 JSON에는 같은 소켓의 `SupplyIntake` 객체를 넣고 `PeerUID`를 API 서비스 UID로 지정한다. GitHub도 쓰는 설치에서는 기존 `GitHub.Intake`를 공유할 수 있다. 두 객체를 지정하면 경로와 UID가 같아야 한다.

API와 worker 각각의 환경에 `CODENAME_OCI_TRUST_KEYS_FILE`을 지정한다. 파일에는 `Organization`, `Registry`, `Generation`, `PublicKey` 객체 배열을 둔다. 조직·레지스트리 ID는 UUID, 세대는 양의 정수, 공개 키는 32바이트 Ed25519 키의 표준 Base64다. 각 서비스 사용자가 읽을 수 있는 개별 `0600` 파일에 같은 키를 배치한다. 개인 키는 외부 CI에서 관리한다. 비공개 레지스트리에는 등록된 읽기 자격을 사용한다. Docker 워크로드의 `registry-pull` 버전에는 공급자가 발급한 해당 저장소의 읽기 전용 단기 자격을 등록한다. 노드 에이전트는 시스템 TLS 신뢰 저장소를 사용해 승인된 HTTPS origin에서 이미지 데이터를 받고, 모든 digest를 검증한 OCI 아카이브를 Docker에 적재한다. 저장소가 별도 토큰 서버를 사용하는 경우 이미 발급된 Bearer 토큰을 등록한다.

1. 외부 CI는 승인된 저장소에 이미지를 올린 뒤 이미지 digest와 플랫폼을 확인한다.
2. Ed25519로 `codename/registry-image/v1`과 NUL 한 바이트 뒤에 붙인 압축 JSON을 서명한다. JSON 키 순서는 `Organization`, `Registry`, `Generation`, `Repository`, `Digest`, `Platforms`다. `Repository`는 승인된 전체 HTTPS 저장소, `Digest`는 SHA-256의 32바이트 정수 배열, `Platforms`는 사전순 문자열 배열이다. 정확한 인코딩은 `attestation.OCIApprovalMessage`를 따른다.
3. 같은 저장소에 이미지 digest를 `subject`로 하는 OCI 이미지 매니페스트를 첨부한다. `artifactType`은 `application/vnd.codename.oci-approval.v1+json`이다. `example.codename.oci-approval.v1` annotation 값에는 `Platforms` 배열과 `Signature` 문자열을 담은 JSON을 넣는다. 서명은 64바이트의 표준 Base64다. 같은 digest에 이 형식의 승인 산출물은 하나만 유지한다.
4. 외부 CI의 기존 아티팩트 제출과 digest 배포 계획을 실행한다. worker는 OCI Referrers API와 표준 호환 인덱스를 사용해 산출물을 찾고 이미지와 승인 매니페스트를 digest로 읽는다. worker가 확인한 원래 서명을 API가 같은 조직·레지스트리·세대의 키로 다시 검증한 뒤 리비전을 확정한다.

## 호스트 업그레이드

설치 도구가 배포 저장소의 HTTPS URL과 최초 TUF root 파일의 SHA-256을 별도로 확인한 뒤, root 소유의 `/etc/codename/upgrade.json`을 준비한다. 설치에 맞는 네이티브 훅, 고정한 goose, 운영용 DB 자격이 준비되면 다음 구성을 사용할 수 있다.

```json
{
  "release": {
    "repository": "https://releases.example.net/codename",
    "rootFile": "/etc/codename/release-root.json",
    "rootSHA256": "<설치 시 독립 확인한 SHA-256>",
    "channel": "stable",
    "keyless": {
      "executable": "/usr/local/bin/cosign",
      "identity": "https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/heads/main",
      "issuer": "https://token.actions.githubusercontent.com",
      "trustedRoot": "/etc/codename/sigstore-trusted-root.json"
    }
  },
  "installedVersion": "v0.1.0",
  "hook": "/usr/local/libexec/codename-upgrade",
  "migration": {
    "goose": "/usr/local/libexec/codename/goose",
    "databaseDsnFile": "/etc/codename/migrator.dsn"
  },
  "auto": false
}
```

- `codename-server upgrade`는 설치 호스트에서 실행한다. `/etc/codename/upgrade.env`의 `CODENAME_INSTALLATION_ID`와 `CODENAME_RECOVERY_DATABASE_DSN_FILE`은 로컬 복구 역할 자격을 지정한다. 수동 실행에서도 같은 환경을 사용한다.
- `keyless.identity`와 `keyless.issuer`는 서명 인증서의 신원·OIDC 발급자와 정확히 같아야 하며 정규식은 쓰지 않는다. 신원은 보호 릴리스 브랜치의 `release.yml`(`https://github.com/codename-dev/codename/.github/workflows/release.yml@refs/heads/main`, D-058 출시 기본값)이고, 릴리스 워크플로는 그 브랜치에서 `workflow_dispatch`로만 실행해 서명한다(nightly만 `schedule`을 더한다). 태그 ref로 서명하면 릴리스마다 신원이 바뀌어 검증에 실패한다.
- 저장소 요청은 `Egress`를 거쳐 `repository`의 HTTPS 호스트·경로 범위 안에서만 공개 주소로 연결한다. 리디렉션과 프록시를 쓰지 않으므로 미러도 같은 조건을 지켜야 한다. 바이너리를 바꿀 폴더와 상태 폴더는 root나 실행 사용자만 바꿀 수 있어야 한다.
- 훅은 root 소유 네이티브 실행 파일이고 단계 이름(`preflight`·`backup`·`health`)과 대상 릴리스 버전을 인수로 받는다. `preflight`는 시간·디스크·호환성을 점검한다. `backup`은 검증한 전체 설치 백업이 확보된 뒤 성공한다. `health`는 서비스 재시작 이후 API·DB·큐·노드와 앱 경로를 검증한다. 훅은 단계마다 다시 승인하므로, 훅이 없거나 실패하면 그 단계에서 절차를 멈춘다. 훅은 DDL을 실행하지 않는다.
- expand는 검증한 후보 바이너리가 한다. 도구는 preflight 뒤 TUF와 keyless 검증을 마친 후보를 상태 폴더의 `candidate`(0500)로 두고, expand 직전에 다시 해시해 TUF digest와 같을 때만 후보의 `upgrade expand --version <버전>`을 고정 argv·빈 환경으로 실행한다. 다르면 DDL 없이 `verification` 실패로 닫고 쓰기 잠금을 남기지 않는다. 후보는 `migration.databaseDsnFile`(비공개 파일, 공백·따옴표·`#`·`$`·`\` 없는 `postgres://` URL)의 migrator 자격으로 실행기 잠금(`pg_try_advisory_lock`)을 잡고, 스키마가 자기 내장 이관 범위 안인지 확인한 뒤 `queue.Migrate`와 `migration.goose`로 내장 이관 SQL만 적용하고, 모든 이관이 한 번씩 기록됐는지 확인한다.
  - 다른 실행이 실행기 잠금을 쥐고 있거나, 잠금을 잡은 뒤 1초 안에 migrator 로그인의 다른 세션이 DB에서 사라지지 않으면 후보는 DDL 없이 종료 코드 75로 끝난다. 수동 실행은 한 번 안내한 뒤 2초마다 다시 시도하고 중단 신호로 멈춘다. 타이머 실행은 그 회차를 건너뛴다. 어느 쪽도 DDL 없이 `expand` 실패로 닫고 쓰기 잠금을 남기지 않는다.
  - 도구가 강제 종료되거나 터미널이 닫히면 후보와 goose도 함께 끝나 DDL을 실행하는 프로세스가 남지 않는다. goose의 DB 백엔드는 실행 중이던 문장이 끝날 때까지 남는다. 잠금 대기는 아래 상한에서 끝나고, 실행 중인 문장(예: `CREATE INDEX CONCURRENTLY`)은 끝까지 실행된다. 그 뒤 백엔드가 끝나면서 트랜잭션 이관은 롤백되고, 끝나지 못한 동시 색인은 INVALID로 남는다. 이 세션이 남아 있는 동안 다음 expand는 위의 진행 중으로 끝난다. 도구는 이 백엔드를 끝내지 않는다. 도구는 후보와 goose의 출력을 전달하지 않는다.
  - 실행기와 goose의 DB 세션은 잠금을 최대 1분(`lock_timeout`) 기다린다. 넘으면 그 문장이 `55P03`(`canceling statement due to lock timeout`)으로 실패한다. 실패한 이관의 goose 버전 행(`codename_migrations.goose_db_version`)은 기록되지 않고, 앞서 끝난 이관의 행은 남는다. 이 실패와 위의 중단은 부분 expand 실패여서 쓰기 잠금이 남으므로 `--revert`로 푼다. 막던 트랜잭션이 끝난 뒤 운영자가 `codename-server upgrade`를 직접 실행하면 되돌린 같은 릴리스를 다시 적용한다(자동 적용은 하지 않는다). expand는 기록되지 않은 이관부터 이어서 적용하고, 온라인 색인 이관은 남은 INVALID 색인을 다른 이름으로 옮겨 동시에 지운 뒤 다시 만든다([이관 실패 안내](../../test/integration/postgres/README.md)).
  - 진행 중으로 기다리거나 잠금 대기 상한으로 실패하면 DB 관리자가 `SELECT pid, usename, state, wait_event_type, wait_event, pg_blocking_pids(pid), left(query, 80) FROM pg_stat_activity WHERE datname = current_database()`로 남은 migrator 세션과 그 세션을 막는 트랜잭션을 확인한다. 막던 트랜잭션이 끝나면 남은 세션도 문장을 마치고 끝난다. 기다리지 않으려면 DB 관리자가 남은 migrator 세션을 `pg_cancel_backend`로 취소할 수 있다. 트랜잭션 이관은 롤백되고 동시 색인은 INVALID로 남아 다음 실행이 정리한다. migrator 로그인으로 연 다른 세션(예: 운영자의 psql)도 진행 중으로 보므로 expand 동안 열어 두지 않는다.
- `codename-upgrade-check.timer`를 활성화하면 서명이 확인된 최신 버전이 설치본보다 높고 회수되지 않았을 때만 그 버전과 최소 안전 버전을 API의 `GET /api/v1/access`에 표시하고, 아니면 알림을 지운다. `codename-upgrade.timer`는 설치 운영자가 별도로 활성화하고 `auto`를 `true`로 설정할 때 적용한다. 두 타이머를 함께 쓰면 설치 작업은 같은 호스트 잠금으로 직렬화된다.
- `--auto`는 서명된 게시 시각과 이 설치가 같은 digest의 릴리스를 처음 검증한 시각 중 늦은 쪽부터 48시간이 지나야 적용한다. 시계가 상태 폴더에 기록된 마지막 관측보다 뒤로 가면 자동 적용을 멈춘다. 앞으로 간 시계는 TUF timestamp 만료가 막는다. 헬스 실패로 롤백되었거나 `--revert`로 되돌린 릴리스는 더 높은 버전이 나올 때까지 자동 적용하지 않는다. 운영자가 `codename-server upgrade`를 직접 실행하면 그 릴리스도 적용한다. 서명된 메타데이터가 회수(`recalled`)로 표시한 릴리스는 수동·자동 실행과 설치 검증(`--check --sha256`) 모두 적용 대상으로 고르지 않고 사유를 출력한다. 이미 설치된 회수 릴리스는 그대로 두며 `--revert`는 호환 창 안에서 계속 쓸 수 있다.
- 저장소에 닿지 못한 실행은 감사하지 않는다. 같은 버전·단계의 거부가 이어지면 처음 한 번만 감사하고, 변경 없이 끝난 실행 뒤의 거부는 다시 감사한다.
- 전환은 단계마다 상태 폴더의 `transition.json`에 먼저 기록하고, 종료 사건도 DB 펜스에 커밋하기 전에 기록한다. 중단된 시도가 남아 있으면 다음 실행(수동·`--revert`·타이머 모두)이 새 전환 없이 그 시도를 같은 시도 ID의 종료 감사로 마무리하고 끝난다. 다시 실행하면 정상 절차를 따른다.
  - expand 전(펜스 시작·backup) 중단은 잠금을 푼다. 펜스 커밋 전 중단은 감사 없이 기록만 지운다.
  - expand 중 중단과 부분 expand 실패는 쓰기 잠금을 남긴다.
  - 바이너리 교체·헬스·롤백 중 중단은 서명된 호환 창 안에서 검증된 이전 바이너리로 되돌린다.
  - 성공 커밋 뒤 중단은 기록만 완성한다.
  - 펜스 시작·종료 거래는 감사 행을 넣은 뒤 그 거래 ID를 `transition.json`에 디스크까지 기록하고 나서 COMMIT한다. 다음 실행은 기록한 ID를 `pg_xact_status`로 가린다. 커밋된 종료는 다시 넣지 않고, 커밋되지 않은 종료만 다시 커밋하며, 커밋되지 않은 시작은 감사 없이 기록만 지운다. 그래서 한 시도의 종료 감사는 최대 한 번이고 언제나 시작 감사 뒤에 온다.
  - 그 거래가 아직 진행 중이면 수동 실행은 그 사실을 알리고 끝나며 타이머 실행은 회차를 건너뛴다. PostgreSQL이 상태를 지울 만큼 오래된 거래면 다시 커밋하지 않고 진단을 남긴 채 기록을 정리한다. 이때 펜스가 잠긴 채 남으면 아래의 실패 잠금 절차로 푼다.
  - 종료 사건을 커밋할 때 DB의 쓰기 잠금이 그 시도의 시작이 건 상태가 아니면, 도구 밖에서(SQL 등으로) 잠금을 바꾼 것이다. 이때 수동·`--revert`·타이머 실행 모두 종료 감사·잠금·`transition.json`을 바꾸지 않고 시도를 연 채 진단으로 끝난다. 도구가 잠금을 스스로 다시 걸거나 시도를 지우지 않는다. 지원 경로는 두 가지다. 하나는 바꾼 잠금을 되돌리고(`installations.upgrade_failed_locked = true`) 다시 실행해 시도를 같은 시도 ID의 종료 감사로 마무리한 뒤, 남은 실패 잠금을 `--revert`로 푸는 것이다. 다른 하나는 설치의 DR 절차다.
- 쓰기 잠금 동안 API는 접근을 줄이는 쓰기만 받는다. 세션 갱신·로그아웃, step-up을 거친 토큰 폐기(그 step-up의 시작·검증과 검증이 남기는 마지막 TOTP 단계 포함), 로그인 시도 정리와 감사 기록이다. 로그인과 세션 생성, 토큰 발급, 다른 동작의 step-up 시작, 사용자·MFA 변경, 확인·복구 코드 소비, 조직 쓰기는 `E-PLATFORM-002`로 거부하므로 잠금 전에 연 세션으로 상태를 확인한다.
- 시도가 열려 있는 동안 root 도구는 `/run/codename-upgrade/attempt.json`(root 소유 0644)에 시도 ID·대상 버전·단계·만료 시각을 펜스 시작 커밋 전에 기록하고, 1분마다 만료를 5분 뒤로 늦추며, 종료 커밋과 기록 정리 뒤 지운다. API는 쓰기 잠금이 있고 이 파일이 만료 전이면 `writeLockReason`을 `upgrade-in-progress`로, 아니면 `upgrade-failed`로 보이며 `upgradeFailureLocked`는 후자일 때만 참이다. 도구가 강제 종료되면 마지막 갱신 5분 뒤, 재부팅으로 파일이 없으면 바로 `upgrade-failed`가 된다.
- 남은 쓰기 잠금은 서명된 호환 창 안에서 `codename-server upgrade --revert`로 검증된 이전 바이너리를 복귀해 푼다. 호환 창이 지나거나 이전 버전이 안전 하한 아래면 설치의 DR 절차를 사용한다. 안전 하한은 서명된 최신 릴리스의 `minSafeVersion`과 아래 `release-floor.json`이 기록한 마지막 검증 릴리스의 `minSafeVersion` 중 높은 값이고, 헬스 실패 뒤의 롤백과 에이전트의 롤백도 같은 하한을 쓴다. `transition.json`이 없거나 손상되었는데 잠금이 남으면 중단된 시도를 마무리할 수 없으므로 같은 DR 절차를 사용한다.
- 상태 폴더의 `release-floor.json`은 TUF와 keyless 검증을 모두 마친 최신 릴리스와 이를 서명한 targets 키를 기록한다. 서명된 최신 릴리스가 이 하한보다 낮거나, 같은 버전인데 digest·게시 정보가 다르면 새 적용을 멈추고 진단을 남긴다. `--check`는 같은 오류로 끝난다. `--revert`는 계속 동작하지만, 역행한 저장소가 안전 하한을 낮추지 못하므로 이전 버전이 하한 릴리스의 `minSafeVersion`보다 낮으면 같은 오류로 거부한다. 그때는 위의 DR 절차를 사용한다. D-058 키 복구로 새 root가 그 targets 키를 빼면 하한을 버리고 다음에 검증한 릴리스가 새 하한이 된다. 키 회전 없이 하한을 지워야 하면 root가 `codename-server upgrade --reset-floor`(에이전트는 `codename-agent upgrade --reset-floor`)를 실행한다. 하한을 버리거나 지운 실행은 그 사실을 도구 출력(타이머 실행은 journal)에 남긴다.
- `repository-binding.json`은 상태 폴더를 `rootSHA256`, 채널, 구성 요소에 묶는다. D-058 재설치처럼 이 값을 바꾸면 다음 실행이 저장된 TUF 메타데이터와 하한을 버리고 새 root부터 다시 검증하며, 그 사실을 도구 출력에 남긴다. `repository`만 바꾼 미러 전환은 회전된 root와 하한을 그대로 쓴다.
- 에이전트는 `/etc/codename/agent-upgrade.json`의 같은 `release` 설정과 `installedVersion`, 노드 고유의 `health` 실행 파일을 사용한다. root가 `codename-agent upgrade`를 호출하면 에이전트 호스트가 독립 검증 후 서비스를 재시작한다. 작업에 승인된 고정 값이 있으면 `--version`, `--binary-sha256`, `--targets-sha256` 세 플래그를 함께 전달한다.

미러의 `metadata/`에는 TUF 메타데이터를, `targets/`에는 `<channel>/<os>/<arch>/<component>/<version>`의 바이너리를 게시한다. 같은 위치의 `latest` 엔트리는 최신 버전의 digest와 서명된 설명을 가리킨다. 버전과 `latest`의 설명에는 `version`, `minSafeVersion`, `channel`, `component`, `os`, `arch`, `observedSince`, `publishedAt`, `compatibleUntil`을 기록한다. 회수는 targets 키로 다시 서명한 메타데이터에서 해당 버전 항목과 `latest` 설명에 `recalled: true`와 `recallReason`(제어 문자 없는 200자 이하)을 더해 알린다. 항목을 지우거나 `latest`를 낮추지 않는다. TUF targets에 각 `<version>.sigstore.json` 번들의 digest도 서명한다.

승격 환경에서 `deploy/install/verify-release.sh <후보 SHA-256>`으로 같은 digest의 TUF 오프라인 승인과 Cosign keyless 서명을 확인한다. `observedSince`부터 `publishedAt`까지 48시간과 설치의 게시 후 자동 적용 지연 48시간은 별도 조건이다. 실제 하드웨어 키 보관과 회전은 D-058 확정 뒤 운영 절차에서 수행한다.

### 등록 토큰과 연결 검증

- 등록 토큰을 발급하는 API에 `CODENAME_ENROLLMENT_URL`(HTTPS 7444), `CODENAME_ENROLLMENT_CA_FILE`(PEM), `CODENAME_ENROLLMENT_TOKEN_KEY_FILE`(32바이트 MAC 키)을 지정한다. 등록 커넥터는 발급자와 같은 MAC 키를 사용하며 작업 서명 키는 별도로 관리한다.
- 라우트의 TXT 확인에는 설치에서 승인한 두 공개 DNS 서버를 `CODENAME_ROUTE_AUTHORITY_IP`와 `CODENAME_ROUTE_RECURSOR_IP`로 지정한다.
- 공급자 범위 검증과 Tailnet 자격 수령은 `CODENAME_EDGE_CHECK_SOCKET`을 통해 워커에서 실행한다. API의 `CODENAME_EDGE_CHECK_WORKER_UID`와 워커의 `CODENAME_EDGE_CHECK_API_UID`는 서로의 UID를 지정한다. 워커에 `CODENAME_SECRET_MASTER_KEY_FILE`과 목적별 age 래핑 키 JSON인 `CODENAME_EDGE_CHECK_KEYS_FILE`을 제공한다. `tailnet-join` 키를 열 수 있는 워커가 준비되면 API 상태에 수령 가능 여부가 표시된다.

## 온라인 복구 체크포인트

설치 DB와 복구 키트를 준비한 뒤 일반 서비스를 열기 전에 로컬 root로 `codename-server checkpoint key init --recovery-key <복구 시드 파일> --backup-recipient <백업 age 공개 수신 키>`를 실행한다. 명령은 `CODENAME_INSTALLATION_ID`와 `CODENAME_RECOVERY_DATABASE_DSN_FILE`을 사용한다. 복구 시드는 32바이트 원시 Ed25519 시드다. 키트의 `checkpoint_verify_key`가 시드의 공개 키와 일치하는지 확인하고, 초기화 뒤 호스트에 임시 제공한 시드 파일을 제거한다.

키 초기화 전에 signer 계정과 그룹 `codename-signer`에 고정 UID와 GID를 할당한다. `/etc/codename/checkpoint-keys/`는 root 소유 0710이며 signer가 자기 시드만 읽는다. 백업은 같은 age 수신 키로 포장한 사본을 포함한다. 백업 수신 키를 바꿀 때는 로컬 root의 `checkpoint key rotate --recovery-key <파일> --backup-recipient <새 수신 키>`로 새 체크포인트 키를 위임하고, 새 백업을 만들어 검증한다. 같은 호스트의 시드 파일만 유실됐다면 검증한 백업과 복구 키트로 `checkpoint key restore --from <백업 digest> --recovery-kit <파일>`을 실행한다. 이 명령의 읽기 전용 저장소 구성 파일은 `CODENAME_BACKUP_CREDENTIAL_FILE`에서 읽는다.
