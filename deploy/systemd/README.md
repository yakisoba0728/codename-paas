# IR-0 서비스 골격

`codename-server@.service`는 `api`, `gateway`, `worker`, `signer` 인스턴스마다 별도 비root 사용자로 실행한다. 바이너리 경로는 `/usr/local/bin`으로 가정한다. `codename-agent.service`는 `/etc/codename/agent.env`의 `CODENAME_GATEWAY`에 HTTPS 원본 주소를 받는다.

이 서비스는 구성 검증과 종료 신호 처리를 확인하는 용도다. DB 자격, 키 마운트, 리스너와 에이전트의 mTLS는 역할 배선 회차에서 연결한다.

## 공급자 worker

`CODENAME_PROVIDER_WORKER_KEYS_FILE`을 지정하면 기본 `worker`가 공급자용 River 큐를 함께 처리한다. worker에는 `CODENAME_WORKER_PRINCIPAL_ID`, `CODENAME_SECRET_MASTER_KEY_FILE`, `CODENAME_PROVIDER_MATERIAL_SOCKET`, `CODENAME_PROVIDER_MATERIAL_API_UID`를 지정한다. API에는 같은 소켓 경로와 `CODENAME_PROVIDER_MATERIAL_WORKER_UID`를 지정한다. 커넥터 토큰이나 tailnet 가입 키 발급을 사용하는 API에는 `CODENAME_PROVIDER_MATERIAL_RECIPIENTS_FILE`로 발급 목적별 공개 수신 키를 제공한다.

키 파일은 `active`(목적별 공개 수신 키)와 `wrapped`(목적별 봉인된 저장 키 배열)를 담은 JSON이다. 지원 목적은 `provider-cloudflare`, `provider-tailscale`, `connector`, `tailnet-join`이다. worker가 가입 키 수령 요청도 맡으면 `CODENAME_TAILNET_CLAIM_SOCKET`과 `CODENAME_TAILNET_CLAIM_API_UID`를 추가한다.

Docker 에지에서 커넥터를 실행하려면 `CODENAME_CLOUDFLARED_EDGE_FILE`과 32바이트짜리 `CODENAME_TUNNEL_ROTATION_KEY_FILE`을 설정한다. 에지 파일의 JSON에는 `organization`, `group`, `server` UUID와 `socket`, `network`, `tokenDirectory`, `origin`을 지정한다. 작업의 승인된 조직·그룹과 등록 에지 서버가 일치하는 경우에만 실행한다. 소켓은 해당 에지의 로컬 rootless Docker 소켓이고, 네트워크는 Traefik으로 연결되는 승인된 로컬 브리지다. `origin`은 Cloudflare가 관측하는 해당 에지의 송신 IP다. `tokenDirectory`는 worker 소유의 권한 `0700`인 tmpfs 디렉터리다. 에지 Docker에는 `tools/versions.lock`에 고정한 `cloudflared` 이미지를 미리 준비한다. worker는 로컬 `codename-agent cloudflared-connector` 경계로 실행 요청을 보낸다. 기본 바이너리는 `/usr/local/bin/codename-agent`이며, 설치 경로가 다르면 `CODENAME_CLOUDFLARED_AGENT_BINARY`를 지정한다. 에지 설정이 없으면 커넥터 실행은 비활성이다.
