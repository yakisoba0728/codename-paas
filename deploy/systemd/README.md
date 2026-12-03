# IR-0 서비스 골격

`codename-server@.service`는 `api`, `gateway`, `worker`, `signer` 인스턴스마다 별도 비root 사용자로 실행한다. 바이너리 경로는 `/usr/local/bin`으로 가정한다. `codename-agent.service`는 `/etc/codename/agent.env`의 `CODENAME_GATEWAY`에 HTTPS 원본 주소를 받는다.

이 서비스는 구성 검증과 종료 신호 처리를 확인하는 용도다. DB 자격, 키 마운트, 리스너와 에이전트의 mTLS는 역할 배선 회차에서 연결한다.

## 전용 빌더 에이전트

전용 빌더 호스트에서는 `codename-builder.service`가 `/etc/codename/builder.env`의 `CODENAME_GATEWAY`와 `CODENAME_AGENT_RUNTIME_CONFIG_JSON`을 읽는다. 런타임 구성은 `role: "builder"`, `runtime: "docker"`, 전용 Docker의 `dockerSocket`, 등록 ID 및 `session`을 지정한다. `journalPath`는 빌더 상태 디렉터리 아래에 둔다. `builder`에는 `dockerPath`, `artifactDir`과 `egress`가 필요하다. `egress.dns`는 공개 DNS IPv4 주소이며 `egress.protected`에는 관리·CP·노드 수신기의 모든 IPv4 대역을 넣는다. 필요한 경우에만 `egress.privateRegistries`에 승인된 IPv4:포트 목록을 지정한다.

`artifactDir`은 서비스 소유의 0700 디렉터리이며, 여유 공간 판정에 출력과 캐시를 모두 반영할 수 있도록 Docker 데이터와 같은 파일시스템에 둔다. 전용 엔진에 고정 BuildKit과 네트워크 보조 이미지를 준비한다. systemd는 빌더 에이전트가 실패하면 재기동한다. 에이전트는 이전 세션을 정리하고 중단된 시도의 저널을 닫은 뒤 두 격리 층을 확인할 때까지 빌드를 보류한다.

## 공급자 worker

`CODENAME_PROVIDER_MATERIAL_SOCKET`을 지정하면 기본 `worker`가 공급자용 River 큐를 함께 처리한다. worker에는 `CODENAME_WORKER_PRINCIPAL_ID`, `CODENAME_PROVIDER_MATERIAL_API_UID`와 공통 키 파일 변수 `CODENAME_SECRET_MASTER_KEY_FILE`, `CODENAME_SECRET_KEYS_FILE`을 지정한다. API에는 같은 소켓 경로와 `CODENAME_PROVIDER_MATERIAL_WORKER_UID`를 지정한다. 커넥터 토큰과 tailnet 가입 키 발급은 `CODENAME_SECRET_RECIPIENTS_FILE`의 `connector`·`tailnet-join` 수신 키를 사용한다.

키 파일의 형식과 소유·모드는 `deploy/roles/README.md`를 따른다. worker가 가입 키 수령 요청도 맡으면 `CODENAME_TAILNET_CLAIM_SOCKET`과 `CODENAME_TAILNET_CLAIM_API_UID`를 추가한다.

### Docker 에지 터널

- worker의 `CODENAME_TUNNEL_CONNECTOR_EDGE_FILE`은 `Organization`, `Group`, `Server` UUID와 Cloudflare가 관측하는 에지 공인 IP `Origin`을 담은 전용 JSON이다. `CODENAME_EDGE_SIGNER_SOCKET`과 `CODENAME_EDGE_SIGNER_UID`는 signer IPC를, `CODENAME_EDGE_WORK_SOCKET`과 `CODENAME_EDGE_WORK_GATEWAY_UID`는 gateway IPC를 지정한다.
- 실행기가 없으면 연산은 `RetryWait`에서 1·2·4·8·15분 간격으로 최대 8회 기다린다. 예산이 소진되면 `platform_executor_unavailable`로 실패하고, 실행 효과가 없는 라우트의 대기 변경을 해제한다. 실행 효과가 있었을 수 있는 라우트는 `Held(result-unknown)`에서 확인을 기다린다.
- gateway 역할 구성의 `EdgeRelay`에 같은 작업 소켓과 worker UID(`Path`, `PeerUID`)를 지정한다. signer의 worker용 소켓은 커넥터 서명 요청도 처리한다. gateway는 에지의 mTLS 작업 스트림으로 서명 봉투를 보낸다.
- 에지 에이전트의 런타임 구성에서 `dockerSocket`을 로컬 루트리스 Docker 소켓으로 지정한다. `edge.connector`의 `groupId`, `serverId`, `network`, `tokenDirectory`, `sealingKeyFile`, `sealingPublicKey`는 각각 에지 그룹, 배치 그룹의 에지 서버, Traefik의 로컬 브리지, 에이전트 소유 tmpfs 하위 디렉터리, 해당 등록의 age X25519 키 파일, 등록 공개 키의 32바이트 hex 값이다. 에이전트는 해당 루트리스 Docker 사용자로 실행한다. 소켓과 tmpfs 상위 디렉터리를 서비스에서 사용할 수 있게 하고 버전 고정 cloudflared 이미지를 준비한다.
- 커넥터 토큰은 등록 키에 봉인해 전달한다. 에이전트는 서명과 터널·노드 결속을 검증한 뒤 같은 사용자로 실행한 에이전트 하위 프로세스의 표준 입력으로 토큰을 전달한다. 하위 프로세스는 `0700` tmpfs 디렉터리에 버전별 파일을 쓰고, 에이전트는 읽기 전용 마운트와 로그 드라이버 `none`으로 커넥터를 시작한다. 에지가 다시 연결되면 worker는 현재 연결된 세대의 토큰을 새 세션에 다시 봉인한다.


## 호스트 업그레이드

설치 도구가 배포 저장소의 HTTPS URL과 최초 TUF root 파일의 SHA-256을 별도로 확인한 뒤, root 소유의 `/etc/codename/upgrade.json`을 준비한다. 설치에 맞는 네이티브 훅과 운영용 DB 자격이 준비되면 다음 구성을 사용할 수 있다.

```json
{
  "release": {
    "repository": "https://releases.example.net/codename",
    "rootFile": "/etc/codename/release-root.json",
    "rootSHA256": "<설치 시 독립 확인한 SHA-256>",
    "channel": "stable",
    "keyless": {
      "executable": "/usr/local/bin/cosign",
      "identity": "<승인된 릴리스 워크플로의 인증서 신원>",
      "issuer": "https://token.actions.githubusercontent.com",
      "trustedRoot": "/etc/codename/sigstore-trusted-root.json"
    }
  },
  "installedVersion": "v0.1.0",
  "hook": "/usr/local/libexec/codename-upgrade",
  "auto": false
}
```

- `codename-server upgrade`는 설치 호스트에서 실행한다. `/etc/codename/upgrade.env`의 `CODENAME_INSTALLATION_ID`와 `CODENAME_RECOVERY_DATABASE_DSN_FILE`은 로컬 복구 역할 자격을 지정한다. 수동 실행에서도 같은 환경을 사용한다.
- `keyless.identity`는 서명 인증서의 신원과 정확히 같아야 한다. GitHub Actions라면 `https://github.com/<조직>/<저장소>/.github/workflows/<워크플로>.yml@refs/heads/<브랜치>` 형식이므로, 릴리스는 고정 브랜치에서 서명한다. 태그 ref로 서명하면 릴리스마다 신원이 바뀌어 검증에 실패한다.
- 저장소 요청은 `Egress`를 거쳐 `repository`의 HTTPS 호스트·경로 범위 안에서만 공개 주소로 연결한다. 리디렉션과 프록시를 쓰지 않으므로 미러도 같은 조건을 지켜야 한다. 바이너리를 바꿀 폴더와 상태 폴더는 root나 실행 사용자만 바꿀 수 있어야 한다.
- 훅은 root 소유 네이티브 실행 파일이다. `preflight`·`backup`·`health`는 단계 이름과 대상 릴리스 버전을, `expand`는 `expand <버전> <후보 경로> <SHA-256>`을 인수로 받는다. `preflight`는 시간·디스크·호환성을 점검한다. `backup`은 검증한 전체 설치 백업이 확보된 뒤 성공한다. 후보 경로는 상태 폴더 안의 `candidate`이고, TUF와 keyless 검증을 마친 후보 바이너리(0500)가 훅이 끝날 때까지 놓인다. `expand`는 그 파일의 digest가 인수와 같을 때만 해당 버전의 재시도 가능한 호환 DDL을 실행한다. 후보 바이너리가 DDL을 직접 제공하는 방식은 청사진 확정 뒤 따른다. `health`는 서비스 재시작 이후 API·DB·큐·노드와 앱 경로를 검증한다. 훅은 단계마다 다시 승인하므로, 훅이 없거나 실패하면 그 단계에서 절차를 멈춘다.
- `codename-upgrade-check.timer`를 활성화하면 서명이 확인된 버전과 최소 안전 버전을 API의 `GET /api/v1/access`에 표시한다. `codename-upgrade.timer`는 설치 운영자가 별도로 활성화하고 `auto`를 `true`로 설정할 때 적용한다. 두 타이머를 함께 쓰면 설치 작업은 같은 호스트 잠금으로 직렬화된다.
- `--auto`는 서명된 게시 시각과 이 설치가 같은 digest의 릴리스를 처음 검증한 시각 중 늦은 쪽부터 48시간이 지나야 적용한다. 시계가 상태 폴더에 기록된 마지막 관측보다 뒤로 가면 자동 적용을 멈춘다. 앞으로 간 시계는 TUF timestamp 만료가 막는다. 헬스 실패로 롤백되었거나 `--revert`로 되돌린 릴리스는 더 높은 버전이 나올 때까지 자동 적용하지 않는다. 운영자가 `codename-server upgrade`를 직접 실행하면 그 릴리스도 적용한다.
- 저장소에 닿지 못한 실행은 감사하지 않는다. 같은 버전·단계의 거부가 이어지면 처음 한 번만 감사하고, 변경 없이 끝난 실행 뒤의 거부는 다시 감사한다.
- 전환은 단계마다 상태 폴더의 `transition.json`에 먼저 기록하고, 종료 사건도 DB 펜스에 커밋하기 전에 기록한다. 중단된 시도가 남아 있으면 다음 실행(수동·`--revert`·타이머 모두)이 새 전환 없이 그 시도를 같은 시도 ID의 종료 감사로 마무리하고 끝난다. 다시 실행하면 정상 절차를 따른다.
  - expand 전(펜스 시작·backup) 중단은 잠금을 푼다. 펜스 커밋 전 중단은 감사 없이 기록만 지운다.
  - expand 중 중단과 부분 expand 실패는 쓰기 잠금을 남긴다.
  - 바이너리 교체·헬스·롤백 중 중단은 서명된 호환 창 안에서 검증된 이전 바이너리로 되돌린다.
  - 성공 커밋 뒤 중단은 기록만 완성한다.
- 쓰기 잠금 동안 API는 접근을 줄이는 쓰기만 받는다. 세션 갱신·로그아웃, step-up을 거친 토큰 폐기, 로그인 시도 정리와 감사 기록이다. 로그인과 세션 생성, 토큰 발급, 사용자·MFA 변경, 조직 쓰기는 `E-PLATFORM-002`로 거부하므로 잠금 전에 연 세션으로 상태를 확인한다.
- 남은 쓰기 잠금은 서명된 호환 창 안에서 `codename-server upgrade --revert`로 검증된 이전 바이너리를 복귀해 푼다. 호환 창이 지나거나 이전 버전이 안전 하한 아래면 설치의 DR 절차를 사용한다. `transition.json`이 없거나 손상되었는데 잠금이 남으면 중단된 시도를 마무리할 수 없으므로 같은 DR 절차를 사용한다.
- 상태 폴더의 `release-floor.json`은 TUF와 keyless 검증을 모두 마친 최신 릴리스와 이를 서명한 targets 키를 기록한다. 서명된 최신 릴리스가 이 하한보다 낮거나, 같은 버전인데 digest·게시 정보가 다르면 새 적용을 멈추고 진단을 남긴다. `--check`는 같은 오류로 끝나고 `--revert`는 계속 동작한다. D-058 키 복구로 새 root가 그 targets 키를 빼면 하한을 버리고 다음에 검증한 릴리스가 새 하한이 된다. 키 회전 없이 하한을 지워야 하면 root가 `codename-server upgrade --reset-floor`(에이전트는 `codename-agent upgrade --reset-floor`)를 실행한다.
- `repository-binding.json`은 상태 폴더를 `repository`, `rootSHA256`, 채널, 구성 요소에 묶는다. D-058 재설치처럼 이 값을 바꾸면 다음 실행이 저장된 TUF 메타데이터와 하한을 버리고 새 root부터 다시 검증한다.
- 에이전트는 `/etc/codename/agent-upgrade.json`의 같은 `release` 설정과 `installedVersion`, 노드 고유의 `health` 실행 파일을 사용한다. root가 `codename-agent upgrade`를 호출하면 에이전트 호스트가 독립 검증 후 서비스를 재시작한다. 작업에 승인된 고정 값이 있으면 `--version`, `--binary-sha256`, `--targets-sha256` 세 플래그를 함께 전달한다.

미러의 `metadata/`에는 TUF 메타데이터를, `targets/`에는 `<channel>/<os>/<arch>/<component>/<version>`의 바이너리를 게시한다. 같은 위치의 `latest` 엔트리는 최신 버전의 digest와 서명된 설명을 가리킨다. 버전과 `latest`의 설명에는 `version`, `minSafeVersion`, `channel`, `component`, `os`, `arch`, `observedSince`, `publishedAt`, `compatibleUntil`을 기록한다. TUF targets에 각 `<version>.sigstore.json` 번들의 digest도 서명한다.

승격 환경에서 `deploy/install/verify-release.sh <후보 SHA-256>`으로 같은 digest의 TUF 오프라인 승인과 Cosign keyless 서명을 확인한다. `observedSince`부터 `publishedAt`까지 48시간과 설치의 게시 후 자동 적용 지연 48시간은 별도 조건이다. 실제 하드웨어 키 보관과 회전은 D-058 확정 뒤 운영 절차에서 수행한다.
