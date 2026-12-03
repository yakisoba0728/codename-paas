# IR-0 서비스 골격

`codename-server@.service`는 `api`, `gateway`, `worker`, `signer` 인스턴스마다 별도 비root 사용자로 실행한다. 바이너리 경로는 `/usr/local/bin`으로 가정한다. `codename-agent.service`는 `/etc/codename/agent.env`의 `CODENAME_GATEWAY`에 HTTPS 원본 주소를 받는다.

이 서비스는 구성 검증과 종료 신호 처리를 확인하는 용도다. DB 자격, 키 마운트, 리스너와 에이전트의 mTLS는 역할 배선 회차에서 연결한다.

## 공급자 worker

`CODENAME_PROVIDER_WORKER_KEYS_FILE`을 지정하면 기본 `worker`가 공급자용 River 큐를 함께 처리한다. worker에는 `CODENAME_WORKER_PRINCIPAL_ID`, `CODENAME_SECRET_MASTER_KEY_FILE`, `CODENAME_PROVIDER_MATERIAL_SOCKET`, `CODENAME_PROVIDER_MATERIAL_API_UID`를 지정한다. API에는 같은 소켓 경로와 `CODENAME_PROVIDER_MATERIAL_WORKER_UID`를 지정한다. 커넥터 토큰이나 tailnet 가입 키 발급을 사용하는 API에는 `CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE`로 발급 목적별 공개 수신 키를 제공한다.

키 파일은 `active`(목적별 공개 수신 키)와 `wrapped`(목적별 봉인된 저장 키 배열)를 담은 JSON이다. 지원 목적은 `provider-cloudflare`, `provider-tailscale`, `connector`, `tailnet-join`이다. worker가 가입 키 수령 요청도 맡으면 `CODENAME_TAILNET_CLAIM_SOCKET`과 `CODENAME_TAILNET_CLAIM_API_UID`를 추가한다.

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
- 훅은 단계 이름과 대상 릴리스 버전을 인수로 받는 root 소유 네이티브 실행 파일이다. `preflight`는 시간·디스크·호환성을 점검한다. `backup`은 검증한 전체 설치 백업이 확보된 뒤 성공한다. `expand`는 해당 버전에 대해 설치에 준비된 재시도 가능한 호환 DDL만 실행한다. `health`는 서비스 재시작 이후 API·DB·큐·노드와 앱 경로를 검증한다. 훅이 없거나 실패하면 절차를 진행할 수 없다.
- `codename-upgrade-check.timer`를 활성화하면 서명이 확인된 버전과 최소 안전 버전을 API의 `GET /api/v1/access`에 표시한다. `codename-upgrade.timer`는 설치 운영자가 별도로 활성화하고 `auto`를 `true`로 설정할 때 적용한다. 두 타이머를 함께 쓰면 설치 작업은 같은 호스트 잠금으로 직렬화된다.
- 부분 expand 실패 시 쓰기 잠금이 남는다. 서명된 호환 창 안에서 `codename-server upgrade --revert`로 검증된 이전 바이너리를 복귀한다. 호환 창이 지나거나 이전 버전이 안전 하한 아래면 설치의 DR 절차를 사용한다.
- 에이전트는 `/etc/codename/agent-upgrade.json`의 같은 `release` 설정과 `installedVersion`, 노드 고유의 `health` 실행 파일을 사용한다. root가 `codename-agent upgrade`를 호출하면 에이전트 호스트가 독립 검증 후 서비스를 재시작한다. 작업에 승인된 고정 값이 있으면 `--version`, `--binary-sha256`, `--targets-sha256` 세 플래그를 함께 전달한다.

미러의 `metadata/`에는 TUF 메타데이터를, `targets/`에는 `<channel>/<os>/<arch>/<component>/<version>`의 바이너리를 게시한다. 같은 위치의 `latest` 엔트리는 최신 버전의 digest와 서명된 설명을 가리킨다. 버전과 `latest`의 설명에는 `version`, `minSafeVersion`, `channel`, `component`, `os`, `arch`, `observedSince`, `publishedAt`, `compatibleUntil`을 기록한다. TUF targets에 각 `<version>.sigstore.json` 번들의 digest도 서명한다.

승격 환경에서 `deploy/install/verify-release.sh <후보 SHA-256>`으로 같은 digest의 TUF 오프라인 승인과 Cosign keyless 서명을 확인한다. `observedSince`부터 `publishedAt`까지 48시간과 설치의 게시 후 자동 적용 지연 48시간은 별도 조건이다. 실제 하드웨어 키 보관과 회전은 D-058 확정 뒤 운영 절차에서 수행한다.
